<?php

/**
 * -------------------------------------------------------------------------
 * Docker Inventory plugin for GLPI
 * Copyright (C) 2026 Vincent GUILLOTTE
 * https://github.com/parime/glpi-docker-inventory
 * -------------------------------------------------------------------------
 * LICENSE
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version. See LICENSE for the full text.
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Dockerinventory;

use CronTask;
use Glpi\Application\View\TemplateRenderer;
use GLPIKey;
use GlpiPlugin\Dockerinventory\Agent\AgentInventoryImporter;
use GlpiPlugin\Dockerinventory\Compat\Base\ConnectionBase;
use GlpiPlugin\Dockerinventory\Compat\ClientIdentity;
use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Docker\DockerContext;
use GlpiPlugin\Dockerinventory\Docker\EngineClient;
use GlpiPlugin\Dockerinventory\Docker\EngineConnection;
use GlpiPlugin\Dockerinventory\Docker\EngineException;
use GlpiPlugin\Dockerinventory\Falco\FalcoClient;
use GlpiPlugin\Dockerinventory\Falco\FalcoContext;
use GlpiPlugin\Dockerinventory\Falco\FalcoImporter;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\Harbor\ArtifactFindings;
use GlpiPlugin\Dockerinventory\Harbor\ArtifactSboms;
use GlpiPlugin\Dockerinventory\Harbor\HarborClient;
use GlpiPlugin\Dockerinventory\Harbor\HarborImporter;
use GlpiPlugin\Dockerinventory\Helm\ChartRepository;
use GlpiPlugin\Dockerinventory\Helm\HelmException;
use GlpiPlugin\Dockerinventory\Helm\HelmInventory;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesContext;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespaceInventory;
use GlpiPlugin\Dockerinventory\Kubernetes\TrivyOperatorReader;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessReader;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Portainer\ServerAddress;
use GlpiPlugin\Dockerinventory\Portainer\UrlPolicy;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxClient;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxContext;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxImporter;
use GlpiPlugin\Dockerinventory\Registry\RegistryClient;
use GlpiPlugin\Dockerinventory\Registry\RegistryContext;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Registry\RegistryImporter;
use GlpiPlugin\Dockerinventory\Registry\RegistryResolver;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;
use GlpiPlugin\Dockerinventory\Ticket\PlatformTickets;
use GlpiPlugin\Dockerinventory\Ticket\TicketPolicy;
use GlpiPlugin\Dockerinventory\Ticket\VulnTicketPolicy;
use GlpiPlugin\Dockerinventory\Traefik\TraefikClient;
use GlpiPlugin\Dockerinventory\Traefik\TraefikContext;
use GlpiPlugin\Dockerinventory\Traefik\TraefikException;
use GlpiPlugin\Dockerinventory\Traefik\TraefikMapper;
use GlpiPlugin\Dockerinventory\Traefik\TraefikReader;
use GlpiPlugin\Dockerinventory\Wud\WudClient;
use GlpiPlugin\Dockerinventory\Wud\WudContext;
use GlpiPlugin\Dockerinventory\Wud\WudException;
use GlpiPlugin\Dockerinventory\Wud\WudImporter;
use Session;

/**
 * Connexion à une source de l'inventaire, de l'un des types :
 * - Portainer : adresse, clé d'API (chiffrée avec la clé de GLPI, jamais réaffichée),
 *   environnement GLPI des applications créées pour ses stacks, tickets de mise à jour de ses
 *   services (désactivés par défaut : seuil, catégorie, groupe, modèle de ticket ; fin de support ;
 *   vulnérabilités des images analysées par Harbor) ;
 * - What's Up Docker (WUD) : adresse, utilisateur et mot de passe facultatifs (authentification
 *   basique ; mot de passe chiffré dans la même colonne que la clé Portainer, jamais réaffiché) ;
 * - Harbor : adresse, compte robot en lecture seule facultatif (mot de passe chiffré de la même
 *   façon), hôte du registre dans les images s'il diffère de l'adresse. Sert au repli sans WUD
 *   (liste des tags par l'API v2 des registres) et à la lecture des projets, dépôts, artefacts et
 *   analyses de vulnérabilités par l'API REST de Harbor (#9) ;
 * - Kubernetes : adresse de l'API du cluster (HTTPS), jeton d'un compte de service en lecture seule
 *   (chiffré dans la même colonne, jamais réaffiché), certificat d'autorité facultatif, namespaces
 *   ignorés, environnement des applications créées et tickets, comme Portainer (#31).
 * - Traefik : adresse de l'API, utilisateur et mot de passe (basicAuth) ou jeton porteur, chiffré et
 *   jamais réaffiché ; lecture sur clic seulement des routes appliquées (#80).
 * - Proxmox VE : adresse d'un nœud (HTTPS), jeton d'API d'un compte au rôle PVEAuditor (identifiant dans
 *   `username`, secret chiffré, jamais réaffiché), certificat d'autorité facultatif ; conteneurs LXC (#82).
 * - Falco : adresse de Falcosidekick-UI, utilisateur et mot de passe facultatifs (chiffré, jamais réaffiché),
 *   priorité la moins grave lue, durée de conservation et priorité des tickets proposés (#202).
 * - Docker Engine : adresse du moteur ou de son proxy en lecture, certificat d'autorité, certificat client et
 *   sa clé privée (chiffrée dans la même colonne que la clé Portainer, jamais réaffichée) (#79).
 * - GitLab Container Registry : adresse de GitLab (seule à recevoir le compte), hôte du registre dans les
 *   images, utilisateur et jeton facultatifs ; GHCR : adresse du registre (ghcr.io), mêmes champs (#79).
 * Le type se choisit à la création et ne change plus.
 *
 * Réservé aux administrateurs de la configuration de GLPI (droit « Configuration » en
 * modification), pour la lecture comme pour l'écriture : une connexion donne accès à toute
 * l'infrastructure de conteneurs.
 */
class Connection extends ConnectionBase
{
    public const RIGHTNAME = 'config';
    public const UNDISCLOSED_FIELDS = ['api_key'];

    public const STATUS_NEVER = 0;
    public const STATUS_OK = 1;
    public const STATUS_PARTIAL = 2;
    public const STATUS_ERROR = 3;
    /** Lu sans erreur, mais à vérifier : par exemple un compte Portainer qui ne voit rien. */
    public const STATUS_WARNING = 4;

    /**
     * Lectures qui ont rafraîchi l'inventaire (#10) : réussies, même en partie. Un avertissement (compte
     * qui ne voit rien) ou un échec ne change pas la date du dernier import réussi.
     */
    public const SUCCESS_STATUSES = [self::STATUS_OK, self::STATUS_PARTIAL];

    /** Champs du formulaire rendus après une modification refusée : jamais le secret. */
    private const FORM_FIELDS = [
        'name', 'is_active', 'host', 'port', 'base_path', 'allow_http', 'username', 'registry_host',
        'ca_certificate', 'client_certificate', 'comment', 'applianceenvironments_id', 'k8s_excluded_namespaces',
        'k8s_trivy_operator', 'helm_repositories', 'harbor_details', 'harbor_sbom', 'check_env_variables',
        'measure_usage', 'falco_priority', 'falco_retention', 'falco_ticket_priority', 'ticket_enabled',
        'ticket_threshold', 'ticket_itilcategories_id', 'ticket_groups_id', 'ticket_tickettemplates_id',
        'ticket_eol_enabled', 'ticket_eol_days', 'ticket_vuln_enabled', 'ticket_vuln_severity',
    ];

    public const TYPE_PORTAINER = 'portainer';
    public const TYPE_WUD = 'wud';
    public const TYPE_HARBOR = 'harbor';
    public const TYPE_KUBERNETES = 'kubernetes';
    public const TYPE_TRAEFIK = 'traefik';
    /** Conteneurs Docker déjà inventoriés par l'agent GLPI (#184) : ni adresse ni compte. */
    public const TYPE_AGENT = 'glpi_agent';
    /** Conteneurs LXC de Proxmox VE (#82). */
    public const TYPE_PROXMOX = 'proxmox';

    /** Alertes d'exécution de Falco, lues dans Falcosidekick-UI (#202). */
    public const TYPE_FALCO = 'falco';

    /** Moteur Docker joint directement, sans Portainer (#79). */
    public const TYPE_DOCKER = 'docker';

    /** Registres dont seule la liste des tags est lue (#79) : GitLab Container Registry et GHCR. */
    public const TYPE_GITLAB = 'gitlab';
    public const TYPE_GHCR = 'ghcr';

    /** Types lus par la vérification des registres (RegistryImporter). */
    public const REGISTRY_TYPES = [self::TYPE_HARBOR, self::TYPE_GITLAB, self::TYPE_GHCR];

    /** Types dont l'import donne des services (applications, tickets réglés sur la connexion). */
    public const WORKLOAD_TYPES = [self::TYPE_PORTAINER, self::TYPE_KUBERNETES, self::TYPE_DOCKER];

    /** Types lus en HTTPS seulement, avec un certificat d'autorité facultatif. */
    private const HTTPS_ONLY_TYPES = [self::TYPE_KUBERNETES, self::TYPE_PROXMOX];

    /** Taille maximale du certificat d'autorité (PEM, chaîne comprise). */
    private const CA_MAX = 65535;

    public static function getTypeName($nb = 0)
    {
        return $nb > 1 ? __('Connexions Docker', 'dockerinventory') : __('Connexion Docker', 'dockerinventory');
    }

    /**
     * @return array<string, string>
     */
    public static function typeLabels(): array
    {
        return [
            self::TYPE_PORTAINER => 'Portainer',
            self::TYPE_DOCKER    => 'Docker Engine / Podman',
            self::TYPE_WUD       => "What's Up Docker (WUD)",
            self::TYPE_HARBOR    => 'Harbor',
            self::TYPE_GITLAB    => 'GitLab Container Registry',
            self::TYPE_GHCR      => 'GitHub Container Registry (GHCR)',
            self::TYPE_KUBERNETES => 'Kubernetes',
            self::TYPE_TRAEFIK => 'Traefik',
            self::TYPE_AGENT   => __("Inventaire de l'agent GLPI", 'dockerinventory'),
            self::TYPE_PROXMOX => 'Proxmox VE',
            self::TYPE_FALCO   => 'Falco (Falcosidekick-UI)',
        ];
    }

    /**
     * GitLab Container Registry ou GHCR (#79) : registre lu pour ses tags seulement.
     */
    public function isTagRegistry(): bool
    {
        return in_array($this->fields['type'] ?? '', [self::TYPE_GITLAB, self::TYPE_GHCR], true);
    }

    public function isDocker(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_DOCKER;
    }

    public function isProxmox(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_PROXMOX;
    }

    public function isFalco(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_FALCO;
    }

    public function isAgent(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_AGENT;
    }

    public function isWud(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_WUD;
    }

    /**
     * Seuils des tickets de mise à jour : écart minimal qui donne un ticket.
     *
     * @return array<string, string>
     */
    public static function ticketThresholdLabels(): array
    {
        return [
            TicketPolicy::THRESHOLD_MAJOR => __('Version majeure seulement', 'dockerinventory'),
            TicketPolicy::THRESHOLD_MINOR => __('Version mineure ou majeure', 'dockerinventory'),
            TicketPolicy::THRESHOLD_PATCH => __('Tout écart de version, correctifs compris', 'dockerinventory'),
        ];
    }

    /**
     * Seuils des tickets de vulnérabilité : gravité minimale qui donne un ticket.
     *
     * @return array<string, string>
     */
    public static function vulnThresholdLabels(): array
    {
        return [
            VulnTicketPolicy::THRESHOLD_CRITICAL => __('Vulnérabilités critiques', 'dockerinventory'),
            VulnTicketPolicy::THRESHOLD_HIGH     => __('Vulnérabilités critiques ou hautes', 'dockerinventory'),
        ];
    }

    public function isTraefik(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_TRAEFIK;
    }

    public function isKubernetes(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_KUBERNETES;
    }

    public function isHarbor(): bool
    {
        return ($this->fields['type'] ?? self::TYPE_PORTAINER) === self::TYPE_HARBOR;
    }

    public static function getIcon()
    {
        return 'ti ti-plug-connected';
    }

    /**
     * Liste des connexions : onglet « Connexions Docker » de la page de configuration du plugin
     * (#35). L'ancienne adresse front/connection.php y redirige.
     */
    public static function getSearchURL($full = true)
    {
        return ConfigPage::url(ConfigPage::TAB_CONNECTIONS, [], (bool) $full);
    }

    public static function canView(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, UPDATE);
    }

    public static function canCreate(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, UPDATE);
    }

    public static function canUpdate(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, UPDATE);
    }

    public static function canDelete(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, UPDATE);
    }

    public static function canPurge(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, UPDATE);
    }

    public function defineTabs($options = [])
    {
        $tabs = [];
        $this->addDefaultFormTab($tabs);

        return $tabs;
    }

    public function rawSearchOptions()
    {
        $options = parent::rawSearchOptions();
        $options[] = [
            'id'         => 3,
            'table'      => static::getTable(),
            'field'      => 'url',
            'name'       => __('Adresse', 'dockerinventory'),
            'datatype'   => 'string',
        ];
        $options[] = [
            'id'            => 7,
            'table'         => static::getTable(),
            'field'         => 'type',
            'name'          => __('Type', 'dockerinventory'),
            'datatype'      => 'specific',
            'searchtype'    => ['equals', 'notequals'],
            'massiveaction' => false,
        ];
        $options[] = [
            'id'         => 4,
            'table'      => static::getTable(),
            'field'      => 'is_active',
            'name'       => __('Active'),
            'datatype'   => 'bool',
        ];
        $options[] = [
            'id'         => 5,
            'table'      => static::getTable(),
            'field'      => 'last_import_date',
            'name'       => __('Dernière lecture', 'dockerinventory'),
            'datatype'   => 'datetime',
            'massiveaction' => false,
        ];
        $options[] = [
            'id'         => 6,
            'table'      => 'glpi_applianceenvironments',
            'field'      => 'name',
            'name'       => __('Environnement des applications créées', 'dockerinventory'),
            'datatype'   => 'dropdown',
        ];
        $options[] = [
            'id'            => 8,
            'table'         => static::getTable(),
            'field'         => 'ticket_enabled',
            'name'          => __('Tickets de mise à jour', 'dockerinventory'),
            'datatype'      => 'bool',
            'massiveaction' => false,
        ];
        $options[] = [
            'id'            => 9,
            'table'         => static::getTable(),
            'field'         => 'ticket_vuln_enabled',
            'name'          => __('Tickets de vulnérabilité', 'dockerinventory'),
            'datatype'      => 'bool',
            'massiveaction' => false,
        ];
        $options[] = [
            'id'            => 10,
            'table'         => static::getTable(),
            'field'         => 'check_env_variables',
            'name'          => __('Secrets en clair signalés', 'dockerinventory'),
            'datatype'      => 'bool',
            'massiveaction' => false,
        ];
        $options[] = [
            'id'         => 80,
            'table'      => 'glpi_entities',
            'field'      => 'completename',
            'name'       => \Entity::getTypeName(1),
            'datatype'   => 'dropdown',
            'massiveaction' => false,
        ];

        return $options;
    }

    /**
     * @param array<string, mixed>|string $values
     * @param array<string, mixed> $options
     */
    public static function getSpecificValueToDisplay($field, $values, array $options = [])
    {
        if ($field === 'type') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;

            return htmlescape(self::typeLabels()[$value] ?? $value);
        }

        return parent::getSpecificValueToDisplay($field, $values, $options);
    }

    /**
     * @param array<string, mixed>|string $values
     * @param array<string, mixed> $options
     */
    public static function getSpecificValueToSelect($field, $name = '', $values = '', array $options = [])
    {
        if ($field === 'type') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;

            return \Dropdown::showFromArray(
                (string) $name,
                self::typeLabels(),
                ['display' => false, 'value' => $value] + $options
            );
        }

        return parent::getSpecificValueToSelect($field, $name, $values, $options);
    }

    /**
     * Saisie gardée par GLPI pour la rendre après un refus : sans la clé, le jeton ou le mot de passe, qui
     * n'ont pas à rester en session.
     */
    protected function saveInput()
    {
        $input = $this->input;
        unset($this->input['api_key']);
        parent::saveInput();
        $this->input = $input;
    }

    /**
     * Modification refusée : le formulaire reprend la saisie, sauf le secret. L'enregistrement n'est pas touché.
     */
    private function restoreRefusedUpdate(): bool
    {
        $saved = $_SESSION['saveInput'][self::class] ?? null;
        if (!is_array($saved) || (int) ($saved['id'] ?? 0) !== (int) $this->getID()) {
            return false;
        }
        $this->clearSavedInput();
        foreach (array_intersect_key($saved, array_flip(self::FORM_FIELDS)) as $field => $value) {
            if (array_key_exists($field, $this->fields) && is_scalar($value)) {
                $this->fields[$field] = $value;
            }
        }

        return true;
    }

    /** Valeurs proposées pour une nouvelle connexion : un objet neuf n'a pas celles de la base. */
    private function setFormDefaults(): void
    {
        $this->fields['is_active'] = 1;
        $this->fields['falco_priority'] = FalcoMapper::WARNING;
        $this->fields['falco_retention'] = FalcoImporter::DEFAULT_RETENTION;
        $this->fields['falco_ticket_priority'] = -1;
        $this->fields['k8s_excluded_namespaces'] = KubernetesMapper::DEFAULT_EXCLUDED;
        $this->fields['ticket_threshold'] = TicketPolicy::THRESHOLD_MAJOR;
        $this->fields['ticket_eol_days'] = Lifecycle\Settings::DEFAULT_WARNING_DAYS;
        $this->fields['ticket_vuln_severity'] = VulnTicketPolicy::THRESHOLD_CRITICAL;
    }

    public function showForm($ID, array $options = [])
    {
        // Lu avant initForm(), qui rend la saisie d'un ajout refusé puis l'oublie.
        $restored = self::isNewID($ID) && isset($_SESSION['saveInput'][self::class]);
        $this->initForm($ID, $options);
        $renderer = TemplateRenderer::getInstance();
        if ($this->isNewItem()) {
            $type = (string) ($options['type'] ?? '');
            if (!isset(self::typeLabels()[$type])) {
                // Nouvelle connexion : d'abord le type (les champs en dépendent).
                $renderer->display('@dockerinventory/connection_type_choice.html.twig', [
                    'form_url' => self::getFormURL(),
                    'list_url' => ConfigPage::url(),
                ]);

                return true;
            }
            $this->fields['type'] = $type;
            if (!$restored) {
                $this->setFormDefaults();
            }
        } else {
            $restored = $this->restoreRefusedUpdate();
            $renderer->display('@dockerinventory/_connection_state.html.twig', $this->stateView());
        }
        $report = json_decode((string) ($this->fields['last_import_report'] ?? ''), true);
        $actions = match (true) {
            $this->isWud()    => 'wud_actions',
            $this->isHarbor() => 'harbor_actions',
            $this->isTagRegistry() => 'registry_actions',
            $this->isKubernetes() => 'kubernetes_actions',
            $this->isTraefik() => 'traefik_actions',
            $this->isAgent()   => 'agent_actions',
            $this->isProxmox() => 'proxmox_actions',
            $this->isFalco()   => 'falco_actions',
            default           => 'connection_actions',
        };

        $renderer->display('@dockerinventory/connection_form.html.twig', [
            'item'        => $this,
            'params'      => $options,
            'is_wud'      => $this->isWud(),
            'is_harbor'   => $this->isHarbor(),
            'is_kubernetes' => $this->isKubernetes(),
            'is_traefik'  => $this->isTraefik(),
            'is_agent'    => $this->isAgent(),
            'is_proxmox'  => $this->isProxmox(),
            'is_falco'    => $this->isFalco(),
            'is_docker'   => $this->isDocker(),
            'is_registry' => $this->isTagRegistry(),
            'falco_priorities' => RuntimeAlert::priorityChoices(),
            'falco_max_retention' => FalcoImporter::MAX_RETENTION,
            'type_label'  => self::typeLabels()[(string) $this->fields['type']] ?? '',
            // Saisie d'un ajout refusé : rien n'est encore enregistré.
            'has_api_key' => !$this->isNewItem() && trim((string) ($this->fields['api_key'] ?? '')) !== '',
            'restored'    => $restored,
            'list_url'    => ConfigPage::url(),
            'choice_url'  => self::getFormURL(),
            'thresholds'  => self::ticketThresholdLabels(),
            'vuln_thresholds' => self::vulnThresholdLabels(),
        ]);
        if (!$this->isNewItem()) {
            $scanReport = json_decode((string) ($this->fields['last_scan_report'] ?? ''), true);
            $renderer->display('@dockerinventory/' . $actions . '.html.twig', [
                'item'          => $this,
                'scan_status_label' => self::statusLabel((int) ($this->fields['last_scan_status'] ?? 0)),
                'scan_report'   => is_array($scanReport) ? $scanReport : null,
                'status_label'  => self::statusLabel((int) ($this->fields['last_import_status'] ?? 0)),
                'report'        => is_array($report) ? $report : null,
                'error_labels'  => self::errorLabels(),
                'metrics_message' => trim(ServiceSizing::metricsMessage(is_array($report) ? $report : [])),
                'sbom_message'  => trim(self::harborSbomMessage($scanReport['sboms'] ?? [])),
                'warning_labels' => self::warningLabels(),
                'gaps'          => ImageVersion::gapInfos(),
                'context_class' => match (true) {
                    $this->isWud()    => WudContext::class,
                    $this->isHarbor(), $this->isTagRegistry() => RegistryContext::class,
                    $this->isKubernetes() => KubernetesContext::class,
                    $this->isTraefik() => TraefikContext::class,
                    $this->isProxmox() => ProxmoxContext::class,
                    $this->isFalco() => FalcoContext::class,
                    $this->isDocker() => DockerContext::class,
                    default           => Portainer\PortainerContext::class,
                },
                'registry_host' => $this->isHarbor() || $this->isTagRegistry() ? RegistryResolver::harborHost(
                    (string) $this->fields['url'],
                    (string) ($this->fields['registry_host'] ?? '')
                ) : '',
                'agent'         => $this->isAgent() ? $this->agentControl() : null,
            ]);
        }

        return true;
    }

    /**
     * En-tête de la fiche : dernier résultat, raisons d'un échec et menu où lire la connexion.
     *
     * @return array<string, mixed>
     */
    private function stateView(): array
    {
        $status = (int) ($this->fields['last_import_status'] ?? 0);
        $report = json_decode((string) ($this->fields['last_import_report'] ?? ''), true);
        $codes = $status === self::STATUS_ERROR ? self::reportErrors($report) : [];
        // Phrase, et non un lien : la configuration ne mène pas à l'exploitation (charte commune, section 9).
        $usage = match (true) {
            $this->isTraefik() => __(
                'Routes lues et lecture sur clic : Parc > Inventaire Docker > Exposition.',
                'dockerinventory'
            ),
            $this->isFalco() => __(
                'Alertes et lecture sur clic : Parc > Inventaire Docker > Exposition > Alertes d’exécution.',
                'dockerinventory'
            ),
            default => __(
                'Pour lire sans attendre : Parc > Inventaire Docker > Services, bloc « Sources ».',
                'dockerinventory'
            ),
        };

        return [
            'item'            => $this,
            'status_label'    => self::statusLabel($status),
            'status_color'    => self::statusColor($status),
            'status_date'     => (string) ($this->fields['last_import_date'] ?? ''),
            'reasons'         => array_map(self::errorLabel(...), $codes),
            'private_network' => preg_grep('/(^|_)private_network$/', $codes) !== [],
            'usage'           => $usage,
            'guide_url'       => self::guideURL(),
            'list_url'        => ConfigPage::url(),
        ];
    }

    /**
     * Codes d'erreur d'un compte rendu de lecture, sans doublon.
     *
     * @return list<string>
     */
    private static function reportErrors(mixed $report): array
    {
        $errors = is_array($report) && is_array($report['errors'] ?? null) ? $report['errors'] : [];

        return array_values(array_unique(array_filter(array_map(
            static fn (mixed $error): string => is_array($error) ? (string) ($error['code'] ?? '') : '',
            $errors
        ))));
    }

    private static function errorLabel(string $code): string
    {
        return self::errorLabels()[$code] ?? $code;
    }

    /** Guide de l'administrateur, en français ou en anglais selon la langue de la personne. */
    public static function guideURL(): string
    {
        $french = str_starts_with((string) ($_SESSION['glpilanguage'] ?? ''), 'fr');

        return 'https://github.com/' . ConfigPage::REPOSITORY . '/blob/main/docs/'
            . ($french ? 'administrateur.md' : 'en/administrator.md');
    }

    /**
     * Connexions actives, visibles, dont la dernière lecture a échoué.
     *
     * @param list<array<string, mixed>> $sources sourceRows()
     * @return list<array{id: int, name: string, reason: string, success: string}>
     */
    public static function failures(array $sources): array
    {
        $failures = [];
        foreach ($sources as $source) {
            if (!$source['is_active'] || $source['status'] !== self::STATUS_ERROR) {
                continue;
            }
            $failures[] = [
                'id'      => (int) $source['id'],
                'name'    => (string) $source['name'],
                'reason'  => implode(' ', array_map(self::errorLabel(...), self::reportErrors($source['report']))),
                'success' => (string) $source['success_date'],
            ];
        }

        return $failures;
    }

    /** Date de la lecture en échec, la plus récente s'il y en a deux (Harbor). */
    public function failureDate(): string
    {
        $dates = array_map(fn (array $read): string => $read[0], $this->failedReads());

        return $dates === [] ? '' : max($dates);
    }

    /** Raison de l'échec, en clair et dans la langue de la session. */
    public function failureReason(): string
    {
        $codes = array_merge(...array_map(
            static fn (array $read): array => self::reportErrors(json_decode($read[1], true)),
            $this->failedReads()
        ));

        return implode(' ', array_unique(array_map(self::errorLabel(...), $codes)));
    }

    /** @return list<array{string, string}> Date et compte rendu de chaque lecture en échec. */
    private function failedReads(): array
    {
        $failed = [];
        foreach (['last_import', 'last_scan'] as $read) {
            if ((int) ($this->fields[$read . '_status'] ?? 0) === self::STATUS_ERROR) {
                $failed[] = [
                    (string) ($this->fields[$read . '_date'] ?? ''),
                    (string) ($this->fields[$read . '_report'] ?? ''),
                ];
            }
        }

        return $failed;
    }

    public function prepareInputForAdd($input)
    {
        $input['type'] = (string) ($input['type'] ?? self::TYPE_PORTAINER);
        if (!isset(self::typeLabels()[$input['type']])) {
            return false;
        }
        $this->fields['type'] = $input['type'];
        if ($input['type'] === self::TYPE_PORTAINER && trim((string) ($input['api_key'] ?? '')) === '') {
            Session::addMessageAfterRedirect(
                htmlescape(__("La clé d'API Portainer est obligatoire.", 'dockerinventory')),
                false,
                ERROR
            );
            return false;
        }
        if ($input['type'] === self::TYPE_KUBERNETES) {
            if (trim((string) ($input['api_key'] ?? '')) === '') {
                Session::addMessageAfterRedirect(
                    htmlescape(__('Le jeton du compte de service Kubernetes est obligatoire.', 'dockerinventory')),
                    false,
                    ERROR
                );
                return false;
            }
            $input['k8s_excluded_namespaces'] ??= KubernetesMapper::DEFAULT_EXCLUDED;
        }
        if ($input['type'] === self::TYPE_PROXMOX) {
            // Identifiant du jeton contrôlé par prepareInput(), même s'il n'est pas envoyé.
            $input['username'] ??= '';
            if (trim((string) ($input['api_key'] ?? '')) === '') {
                Session::addMessageAfterRedirect(
                    htmlescape(__('Le secret du jeton d’API Proxmox VE est obligatoire.', 'dockerinventory')),
                    false,
                    ERROR
                );
                return false;
            }
        }

        return $this->prepareInput($input, true);
    }

    public function prepareInputForUpdate($input)
    {
        return $this->prepareInput($input, false);
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>|false
     */
    private function prepareInput(array $input, bool $isNew): array|false
    {
        if (!$isNew) {
            // Le type ne change pas après la création (les champs en dépendent).
            unset($input['type']);
        }
        if (array_key_exists('username', $input)) {
            $input['username'] = mb_substr(trim((string) $input['username']), 0, 255);
        }
        if (array_key_exists('registry_host', $input)) {
            // « harbor.exemple.test » ou « registry.exemple.test:5000 », tel qu'écrit dans les images.
            $host = strtolower(trim((string) $input['registry_host']));
            $host = rtrim((string) preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $host), '/');
            $input['registry_host'] = mb_substr($host, 0, 255);
            if ($host !== '' && preg_match('#^[a-z0-9.-]+(:\d+)?$#', $host) !== 1) {
                Session::addMessageAfterRedirect(
                    htmlescape(
                        __('Hôte du registre invalide (exemple : registry.exemple.test:5000).', 'dockerinventory')
                    ),
                    false,
                    ERROR
                );
                return false;
            }
        }
        $type = $isNew ? (string) ($input['type'] ?? '') : (string) ($this->fields['type'] ?? '');
        if (
            $type === self::TYPE_PROXMOX && array_key_exists('username', $input)
            && preg_match(ProxmoxClient::TOKEN_ID, $input['username']) !== 1
        ) {
            Session::addMessageAfterRedirect(
                htmlescape(sprintf(
                    __('Identifiant du jeton invalide : utilisateur@domaine!jeton (exemple : %s).', 'dockerinventory'),
                    ProxmoxClient::EXAMPLE_TOKEN_ID
                )),
                false,
                ERROR
            );
            return false;
        }
        if (in_array($type, self::HTTPS_ONLY_TYPES, true)) {
            // HTTPS seulement (le jeton ne circule jamais en clair).
            $input['allow_http'] = 0;
            if (array_key_exists('ca_certificate', $input)) {
                $pem = trim(str_replace("\r\n", "\n", (string) $input['ca_certificate']));
                if ($pem !== '' && !self::isCertificate($pem)) {
                    Session::addMessageAfterRedirect(
                        htmlescape(__(
                            "Certificat d'autorité invalide : coller le contenu PEM (-----BEGIN CERTIFICATE-----...).",
                            'dockerinventory'
                        )),
                        false,
                        ERROR
                    );
                    return false;
                }
                $input['ca_certificate'] = $pem;
            }
        } elseif ($type !== self::TYPE_DOCKER) {
            unset($input['ca_certificate']);
        }
        if ($type !== self::TYPE_DOCKER) {
            unset($input['client_certificate']);
        }
        if ($type === self::TYPE_KUBERNETES) {
            if (array_key_exists('k8s_excluded_namespaces', $input)) {
                $input['k8s_excluded_namespaces'] = KubernetesMapper::normalizeExcluded(
                    (string) $input['k8s_excluded_namespaces']
                );
            }
            if (array_key_exists('k8s_trivy_operator', $input)) {
                // Rapports de Trivy Operator lus à chaque import automatique (#89).
                $input['k8s_trivy_operator'] = (int) (bool) $input['k8s_trivy_operator'];
            }
            $input = $this->prepareHelmRepositories($input);
            if ($input === false) {
                return false;
            }
        } else {
            unset($input['k8s_excluded_namespaces'], $input['k8s_trivy_operator'], $input['helm_repositories']);
        }
        if ($type === self::TYPE_GITLAB && !$this->hasRegistryHost($input, $isNew)) {
            Session::addMessageAfterRedirect(
                htmlescape(__(
                    'L’hôte du registre GitLab est obligatoire (exemple : registry.exemple.test).',
                    'dockerinventory'
                )),
                false,
                ERROR
            );
            return false;
        }
        if ($type !== self::TYPE_HARBOR) {
            unset($input['harbor_details'], $input['harbor_sbom']);
        }
        // Détail des vulnérabilités (#92) et SBOM (#77) des images déployées.
        foreach (['harbor_details', 'harbor_sbom'] as $option) {
            if (array_key_exists($option, $input)) {
                $input[$option] = (int) (bool) $input[$option];
            }
        }
        if ($type === self::TYPE_AGENT) {
            // Lecture dans la base de GLPI : ni adresse, ni compte, ni secret.
            unset($input['host'], $input['port'], $input['base_path'], $input['username'], $input['registry_host']);
            $input['url'] = '';
            $input['allow_http'] = 0;
            $input['api_key'] = '';
            $input['_clear_api_key'] = 0;
        } else {
            $input = $this->prepareAddress($input, $isNew, $type);
            if ($input === false) {
                return false;
            }
        }
        if ($type === self::TYPE_DOCKER) {
            $input = EngineConnection::prepare(
                $input,
                (string) ($this->fields['client_certificate'] ?? ''),
                $isNew ? '' : $this->getDecryptedApiKey(),
                (bool) ($input['allow_http'] ?? $this->fields['allow_http'] ?? false)
            );
            if (is_string($input)) {
                Session::addMessageAfterRedirect(htmlescape($input), false, ERROR);
                return false;
            }
        }

        // Secrets en clair dans les variables d'environnement (#200) : sources de services seulement.
        if (!in_array($type, self::WORKLOAD_TYPES, true)) {
            unset($input['check_env_variables']);
        } elseif (array_key_exists('check_env_variables', $input)) {
            $input['check_env_variables'] = (int) (bool) $input['check_env_variables'];
        }

        // Consommation comparée aux réservations (#93) : mêmes connexions, désactivée par défaut.
        if (!in_array($type, self::WORKLOAD_TYPES, true)) {
            unset($input['measure_usage']);
        } elseif (array_key_exists('measure_usage', $input)) {
            $input['measure_usage'] = (int) (bool) $input['measure_usage'];
        }

        $input = self::prepareFalco($input, $type);

        // Clé (ou mot de passe WUD) laissée vide en modification : celle enregistrée est conservée.
        // Case « Effacer le mot de passe » (WUD sans authentification) : vidée explicitement.
        // Elle reste liée à son serveur : autre adresse, clé à saisir de nouveau (ou à effacer).
        $key = trim((string) ($input['api_key'] ?? ''));
        $optional = [self::TYPE_WUD, self::TYPE_TRAEFIK, self::TYPE_FALCO, self::TYPE_DOCKER, ...self::REGISTRY_TYPES];
        if (!empty($input['_clear_api_key']) && in_array($type, $optional, true)) {
            $input['api_key'] = '';
        } elseif ($type === self::TYPE_AGENT) {
            unset($input['api_key']);
        } elseif ($key === '') {
            unset($input['api_key']);
            if (!$isNew && !$this->keepsSecret($input)) {
                Session::addMessageAfterRedirect(
                    htmlescape(__(
                        "Connexion non enregistrée : l'adresse du serveur a changé. Saisissez de nouveau la clé, "
                        . "le jeton ou le mot de passe : un secret enregistré ne sert qu'au serveur pour lequel "
                        . 'il a été saisi.',
                        'dockerinventory'
                    )),
                    false,
                    ERROR
                );
                return false;
            }
        } else {
            $input['api_key'] = (new GLPIKey())->encrypt($key);
        }
        // Tickets : réglés sur la connexion (Portainer ou Kubernetes) qui importe les services.
        $isPortainer = in_array($type, self::WORKLOAD_TYPES, true);
        $ticketFields = ['ticket_enabled', 'ticket_threshold', 'ticket_itilcategories_id', 'ticket_groups_id',
            'ticket_tickettemplates_id', 'ticket_eol_enabled', 'ticket_eol_days', 'ticket_vuln_enabled',
            'ticket_vuln_severity'];
        foreach ($ticketFields as $field) {
            if (!array_key_exists($field, $input)) {
                continue;
            }
            if (!$isPortainer) {
                // Tickets réglés sur la connexion Portainer des services seulement.
                unset($input[$field]);
            } elseif ($field === 'ticket_threshold') {
                $value = (string) $input[$field];
                $valid = in_array($value, TicketPolicy::THRESHOLDS, true);
                $input[$field] = $valid ? $value : TicketPolicy::THRESHOLD_MAJOR;
            } elseif ($field === 'ticket_vuln_severity') {
                $value = (string) $input[$field];
                $valid = in_array($value, VulnTicketPolicy::THRESHOLDS, true);
                $input[$field] = $valid ? $value : VulnTicketPolicy::THRESHOLD_CRITICAL;
            } elseif ($field === 'ticket_eol_days') {
                $input[$field] = Lifecycle\Settings::clampDays((int) $input[$field]);
            } else {
                $input[$field] = max(0, (int) $input[$field]);
            }
        }
        // Champs tenus par l'import, jamais par le formulaire.
        unset($input['last_import_date'], $input['last_import_status'], $input['last_import_report']);
        unset($input['last_scan_date'], $input['last_scan_status'], $input['last_scan_report']);
        unset($input['last_rbac_date'], $input['last_rbac_status'], $input['last_rbac_report']);
        unset($input['pve_templates'], $input['falco_cursor']);
        unset($input['last_trivy_date'], $input['last_trivy_status'], $input['last_trivy_report']);

        return $input;
    }

    /**
     * Réglages d'une connexion Falco (#202), ramenés aux valeurs possibles ; retirés des autres types.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private static function prepareFalco(array $input, string $type): array
    {
        if ($type !== self::TYPE_FALCO) {
            unset($input['falco_priority'], $input['falco_retention'], $input['falco_ticket_priority']);

            return $input;
        }
        if (array_key_exists('falco_priority', $input)) {
            $input['falco_priority'] = FalcoImporter::priority($input['falco_priority']);
        }
        if (array_key_exists('falco_retention', $input)) {
            $input['falco_retention'] = FalcoImporter::retention((int) $input['falco_retention']);
        }
        if (array_key_exists('falco_ticket_priority', $input)) {
            $rank = filter_var($input['falco_ticket_priority'], FILTER_VALIDATE_INT);
            $input['falco_ticket_priority'] = isset(RuntimeAlert::priorityInfos()[$rank === false ? -1 : $rank])
                ? $rank : RuntimeAlert::NO_TICKET;
        }

        return $input;
    }

    /**
     * Dépôts de charts Helm (#88), une adresse HTTPS par ligne ; vide : aucune comparaison.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>|false
     */
    private function prepareHelmRepositories(array $input): array|false
    {
        if (!array_key_exists('helm_repositories', $input)) {
            return $input;
        }
        $urls = ChartRepository::urls((string) $input['helm_repositories']);
        $invalid = ChartRepository::invalid($urls);
        $error = match (true) {
            $invalid !== null => sprintf(
                __('Dépôt de charts refusé : %s. Une adresse HTTPS sans identifiants par ligne.', 'dockerinventory'),
                $invalid
            ),
            count($urls) > ChartRepository::MAX_REPOSITORIES => sprintf(
                __('Dépôts de charts : %d au plus par connexion.', 'dockerinventory'),
                ChartRepository::MAX_REPOSITORIES
            ),
            default => null,
        };
        if ($error !== null) {
            Session::addMessageAfterRedirect(htmlescape($error), false, ERROR);
            return false;
        }
        $input['helm_repositories'] = implode("\n", $urls);

        return $input;
    }

    /**
     * Le secret enregistré (s'il y en a un) peut-il rester avec l'adresse à enregistrer ?
     *
     * @param array<string, mixed> $input
     */
    private function keepsSecret(array $input): bool
    {
        $registry = (string) ($this->fields['registry_host'] ?? '');
        if (
            $this->fields['type'] === self::TYPE_GITLAB && ($input['registry_host'] ?? $registry) !== $registry
            && (string) ($this->fields['api_key'] ?? '') !== ''
        ) {
            // Le registre reçoit les jetons de lecture que GitLab délivre pour ce compte.
            return false;
        }

        return !array_key_exists('url', $input)
            || (string) ($this->fields['api_key'] ?? '') === ''
            || SecretBinding::sameServer((string) ($this->fields['url'] ?? ''), (string) $input['url']);
    }

    /**
     * Adresse de la source (issue #143). Le formulaire envoie l'hôte, le port et le chemin de base
     * séparément, sans URL : le schéma est ajouté ici (https, ou http si « Utiliser HTTP » est
     * choisi, jamais pour Kubernetes ni Proxmox VE). Un appel direct (API, scripts) peut encore donner `url`
     * complète : ses champs sont alors déduits. Les deux formes restent cohérentes : `url` est
     * toujours l'adresse calculée, et `allow_http` vaut 1 seulement pour une adresse en http.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>|false
     */
    private function prepareAddress(array $input, bool $isNew, string $type): array|false
    {
        $split = array_intersect(['host', 'port', 'base_path'], array_keys($input)) !== [];
        $http = !in_array($type, self::HTTPS_ONLY_TYPES, true)
            && (bool) ($input['allow_http'] ?? ($this->fields['allow_http'] ?? false));

        if (!$split && (array_key_exists('url', $input) || $isNew)) {
            // Adresse complète (appel direct) : contrôle d'origine, puis champs déduits.
            $url = UrlPolicy::normalize((string) ($input['url'] ?? ''));
            $error = UrlPolicy::check($url, $http);
            $parts = $error === null ? ServerAddress::split($url) : null;
            if ($parts === null) {
                $this->refuseAddress($error ?? UrlPolicy::ERROR_INVALID);
                return false;
            }

            return array_merge($input, [
                'url'        => $url,
                'host'       => $parts['host'],
                'port'       => $parts['port'],
                'base_path'  => $parts['base_path'],
                'allow_http' => $parts['http'] ? 1 : 0,
            ]);
        }
        if (!$split && !array_key_exists('allow_http', $input)) {
            return $input;
        }

        // Champs séparés (formulaire), ou seul le protocole change : les champs non envoyés sont
        // ceux de la connexion enregistrée.
        $current = $this->currentAddress();
        $result = ServerAddress::compose(
            (string) ($input['host'] ?? $current['host']),
            (string) ($input['port'] ?? $current['port']),
            (string) ($input['base_path'] ?? $current['base_path']),
            $http
        );
        if (is_string($result)) {
            $this->refuseAddress($result);
            return false;
        }
        $error = UrlPolicy::check($result['url'], $http);
        if ($error !== null) {
            $this->refuseAddress($error);
            return false;
        }
        unset($input['url']);

        return array_merge($input, $result, ['allow_http' => $http ? 1 : 0]);
    }

    /**
     * Hôte, port et chemin enregistrés ; déduits de l'adresse complète s'ils manquent.
     *
     * @return array{host: string, port: int, base_path: string}
     */
    private function currentAddress(): array
    {
        $host = (string) ($this->fields['host'] ?? '');
        if ($host !== '') {
            return [
                'host'      => $host,
                'port'      => (int) ($this->fields['port'] ?? 0),
                'base_path' => (string) ($this->fields['base_path'] ?? ''),
            ];
        }
        $parts = ServerAddress::split((string) ($this->fields['url'] ?? ''));

        return [
            'host'      => $parts['host'] ?? '',
            'port'      => $parts['port'] ?? 0,
            'base_path' => $parts['base_path'] ?? '',
        ];
    }

    private function refuseAddress(string $error): void
    {
        $label = match ($error) {
            ServerAddress::ERROR_HOST => sprintf(
                __('Hôte invalide : un nom ou une adresse IP, sans protocole (exemple : %s).', 'dockerinventory'),
                $this->exampleHost()
            ),
            ServerAddress::ERROR_PORT => __('Port invalide : un nombre de 1 à 65535, ou vide.', 'dockerinventory'),
            ServerAddress::ERROR_PATH => __(
                'Chemin invalide : lettres, chiffres, « - », « _ », « . » et « / » seulement (exemple : /portainer).',
                'dockerinventory'
            ),
            default => $this->urlErrorLabel($error),
        };
        Session::addMessageAfterRedirect(htmlescape($label), false, ERROR);
    }

    /**
     * La connexion examine-t-elle les variables d'environnement (#200) ? Non par défaut.
     */
    public function checksEnvironment(): bool
    {
        return in_array((string) ($this->fields['type'] ?? ''), self::WORKLOAD_TYPES, true)
            && (int) ($this->fields['check_env_variables'] ?? 0) === 1;
    }

    /**
     * La connexion mesure-t-elle la consommation des services (#93) ? Non par défaut.
     */
    public function measuresUsage(): bool
    {
        return in_array((string) ($this->fields['type'] ?? ''), self::WORKLOAD_TYPES, true)
            && (int) ($this->fields['measure_usage'] ?? 0) === 1;
    }

    /**
     * Option des variables d'environnement désactivée (#200) : les constats existants, qui ne
     * seraient plus mis à jour, sont retirés aussitôt.
     */
    // phpcs:ignore PSR1.Methods.CamelCapsMethodName -- nom imposé par CommonDBTM
    public function post_updateItem($history = true)
    {
        parent::post_updateItem($history);
        if (in_array('check_env_variables', $this->updates, true) && !$this->checksEnvironment()) {
            Hardening::removeSecretFindings((int) $this->getID());
        }
        if (in_array('measure_usage', $this->updates, true) && !$this->measuresUsage()) {
            // Historique de consommation effacé avec l'option (#93).
            UsageStore::forget(['plugin_dockerinventory_connections_id' => (int) $this->getID()]);
            ServiceSizing::refresh((int) $this->getID());
        }
        if (in_array('harbor_details', $this->updates, true) && (int) $this->fields['harbor_details'] === 0) {
            ArtifactFindings::forget((int) $this->getID());
        }
        if (in_array('harbor_sbom', $this->updates, true) && (int) $this->fields['harbor_sbom'] === 0) {
            ArtifactSboms::forget((int) $this->getID());
        }
        if (in_array('helm_repositories', $this->updates, true)) {
            HelmInventory::forgetChecks((int) $this->getID());
        }
        if (in_array('entities_id', $this->updates, true) && $this->isFalco()) {
            // Autre entité : les alertes suivent aussitôt, avec les services de cette entité (#202).
            FalcoImporter::link($this);
        }
    }

    /**
     * Connexion Harbor supprimée : ses projets et artefacts (données lues dans Harbor) avec elle.
     */
    public function cleanDBonPurge()
    {
        global $DB;

        $where = ['plugin_dockerinventory_connections_id' => (int) $this->getID()];
        $DB->delete(HarborArtifact::getTable(), $where);
        ArtifactFindings::forget((int) $this->getID());
        ArtifactSboms::forget((int) $this->getID());
        $DB->delete(HarborImporter::PROJECTS_TABLE, $where);
        UsageStore::forget($where);
        // Revue des droits Kubernetes (#90) : lignes lues dans le cluster.
        $DB->delete(AccessReview::BINDINGS_TABLE, $where);
        $DB->delete(AccessReview::ACCOUNTS_TABLE, $where);
        // Revue des accès Portainer (#81) : utilisateurs lus sur le serveur.
        $DB->delete(PortainerAccess::TABLE, $where);
        // Plateforme (#201) : objets à migrer et suivi du ticket (le ticket reste).
        $DB->delete(PlatformInventory::MIGRATIONS_TABLE, $where);
        $DB->delete(PlatformTickets::TABLE, $where);
        // Protections des namespaces (#199).
        $DB->delete(NamespaceInventory::TABLE, $where);
        // Releases Helm (#88).
        $DB->delete(HelmInventory::TABLE, $where);
        // Alertes d'exécution (#202) ; les tickets restent.
        $DB->delete(RuntimeAlert::getTable(), $where);
    }

    /**
     * Un ou plusieurs certificats PEM lisibles par OpenSSL.
     */
    public static function isCertificate(string $pem): bool
    {
        if (strlen($pem) > self::CA_MAX || !str_contains($pem, '-----BEGIN CERTIFICATE-----')) {
            return false;
        }
        $found = preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $pem, $matches);
        if ($found === false || $found === 0) {
            return false;
        }
        if (!function_exists('openssl_x509_read')) {
            return true;
        }
        foreach ($matches[0] as $certificate) {
            if (@openssl_x509_read($certificate) === false) {
                return false;
            }
        }

        return true;
    }

    /**
     * Client de lecture de l'API de ce cluster Kubernetes.
     */
    public function getKubernetesClient(): KubernetesClient
    {
        return new KubernetesClient(
            (string) $this->fields['url'],
            $this->getDecryptedApiKey(),
            (string) ($this->fields['ca_certificate'] ?? '')
        );
    }

    /**
     * Client de lecture de l'API de ce Proxmox VE.
     */
    public function getProxmoxClient(): ProxmoxClient
    {
        return new ProxmoxClient(
            (string) $this->fields['url'],
            (string) ($this->fields['username'] ?? ''),
            $this->getDecryptedApiKey(),
            KubernetesClient::caFile((string) ($this->fields['ca_certificate'] ?? ''))
        );
    }

    public function getDecryptedApiKey(): string
    {
        $stored = (string) ($this->fields['api_key'] ?? '');

        return $stored === '' ? '' : (string) (new GLPIKey())->decrypt($stored);
    }

    /**
     * Client de lecture de ce serveur WUD.
     */
    public function getWudClient(): WudClient
    {
        return new WudClient(
            (string) $this->fields['url'],
            (string) ($this->fields['username'] ?? ''),
            $this->getDecryptedApiKey()
        );
    }

    /**
     * Client de lecture de ce registre Harbor (API v2 des registres).
     */
    /**
     * Client de lecture de cette API Traefik (adresse enregistrée seulement).
     */
    public function getTraefikClient(): TraefikClient
    {
        return new TraefikClient(
            (string) $this->fields['url'],
            (string) ($this->fields['username'] ?? ''),
            $this->getDecryptedApiKey()
        );
    }

    /**
     * Client de lecture de ce Falcosidekick-UI (adresse enregistrée seulement).
     */
    public function getFalcoClient(): FalcoClient
    {
        return new FalcoClient(
            (string) $this->fields['url'],
            (string) ($this->fields['username'] ?? ''),
            $this->getDecryptedApiKey()
        );
    }

    public function getRegistryClient(): RegistryClient
    {
        $url = (string) $this->fields['url'];
        $username = (string) ($this->fields['username'] ?? '');
        $password = $this->getDecryptedApiKey();

        return match ($this->fields['type'] ?? '') {
            self::TYPE_GITLAB => RegistryClient::gitlab(
                parse_url($url, PHP_URL_SCHEME) . '://' . $this->fields['registry_host'],
                $url,
                $username,
                $password
            ),
            self::TYPE_GHCR => RegistryClient::ghcr($url, $username, $password),
            default => RegistryClient::harbor($url, $username, $password),
        };
    }

    /**
     * Client de lecture de l'API REST de ce Harbor (projets, dépôts, artefacts, analyses).
     */
    public function getHarborClient(): HarborClient
    {
        return new HarborClient(
            (string) $this->fields['url'],
            (string) ($this->fields['username'] ?? ''),
            $this->getDecryptedApiKey()
        );
    }

    /**
     * Lecture de l'API de Harbor (projets, artefacts, analyses), puis tickets de vulnérabilité.
     *
     * @return array<string, mixed>
     */
    public function runHarborImport(): array
    {
        return (new HarborImporter())->import($this);
    }

    /**
     * Message du compte rendu d'une lecture de Harbor.
     *
     * @param array<string, mixed> $report
     */
    public static function harborMessage(array $report): string
    {
        $errors = is_array($report['errors'] ?? null) ? $report['errors'] : [];
        if ((int) $report['status'] === self::STATUS_ERROR && $errors !== []) {
            $code = (string) ($errors[0]['code'] ?? '');

            return sprintf(__('Échec : %s', 'dockerinventory'), self::errorLabels()[$code] ?? $code);
        }
        $tickets = is_array($report['tickets'] ?? null) ? $report['tickets'] : [];
        $created = (int) ($tickets['created'] ?? 0);
        $followups = (int) ($tickets['followups'] ?? 0);

        $details = is_array($report['details'] ?? null) ? $report['details'] : [];

        return sprintf(
            __(
                'Harbor lu (%1$s) : %2$d projets, %3$d dépôts, %4$d artefacts dont %5$d analysés, %6$d retirés.',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($report['projects'] ?? 0),
            (int) ($report['repositories'] ?? 0),
            (int) ($report['artifacts'] ?? 0),
            (int) ($report['scanned'] ?? 0),
            (int) ($report['retired'] ?? 0)
        ) . ($created === 0 && $followups === 0 ? '' : ' ' . sprintf(
            __('Tickets de vulnérabilité : %1$d créé(s), %2$d suivi(s) ajouté(s).', 'dockerinventory'),
            $created,
            $followups
        )) . self::harborDetailsMessage($details)
            . self::harborSbomMessage(is_array($report['sboms'] ?? null) ? $report['sboms'] : []);
    }

    /**
     * Fin du message d'une lecture de Harbor : SBOM des images déployées (#77), si la connexion les lit.
     *
     * @param array<string, mixed> $sboms Voir ArtifactSboms::refresh().
     */
    public static function harborSbomMessage(array $sboms): string
    {
        if (empty($sboms['enabled'])) {
            return '';
        }
        $failed = count(is_array($sboms['failed'] ?? null) ? $sboms['failed'] : []);
        $error = (string) ($sboms['error'] ?? '');

        return ' ' . sprintf(
            __('SBOM : %1$d lu(s), %2$d à lire, %3$d image(s) déployée(s) sans SBOM dans Harbor.', 'dockerinventory'),
            (int) ($sboms['read'] ?? 0),
            (int) ($sboms['pending'] ?? 0),
            (int) ($sboms['without'] ?? 0)
        ) . ($failed === 0 ? '' : ' ' . sprintf(__('SBOM illisibles : %d.', 'dockerinventory'), $failed))
            . ($error === '' ? '' : ' ' . sprintf(
                __('Lecture des SBOM arrêtée : %s', 'dockerinventory'),
                self::errorLabels()[$error] ?? $error
            ));
    }

    /**
     * Fin du message d'une lecture de Harbor : détail des vulnérabilités (#92), si la connexion le lit.
     *
     * @param array<string, mixed> $details
     */
    public static function harborDetailsMessage(array $details): string
    {
        if (empty($details['enabled'])) {
            return '';
        }
        $error = (string) ($details['error'] ?? '');
        $message = ' ' . sprintf(
            __('Détail des vulnérabilités : %1$d rapport(s) lu(s), %2$d à lire.', 'dockerinventory'),
            (int) ($details['read'] ?? 0),
            (int) ($details['pending'] ?? 0)
        );

        return $error === '' ? $message : $message . ' ' . sprintf(
            __('Lecture du détail arrêtée : %s', 'dockerinventory'),
            self::errorLabels()[$error] ?? $error
        );
    }

    /**
     * Client de lecture de ce moteur Docker (adresse enregistrée seulement).
     */
    public function getEngineClient(): EngineClient
    {
        $certificate = (string) ($this->fields['client_certificate'] ?? '');

        return new EngineClient(
            (string) $this->fields['url'],
            (string) $this->fields['name'],
            KubernetesClient::caFile((string) ($this->fields['ca_certificate'] ?? '')),
            $certificate === '' ? null : new ClientIdentity($certificate, $this->getDecryptedApiKey())
        );
    }

    /**
     * Client de lecture de ce serveur Portainer.
     */
    public function getClient(): PortainerClient
    {
        return new PortainerClient((string) $this->fields['url'], $this->getDecryptedApiKey());
    }

    /**
     * Import de cette connexion, selon son type.
     *
     * @return array<string, mixed> Compte rendu (Importer ou WudImporter).
     */
    public function runImport(): array
    {
        return match (true) {
            $this->isWud()    => (new WudImporter())->import($this),
            // Registre : vérification de tous les registres (Docker Hub compris).
            $this->isHarbor(), $this->isTagRegistry() => (new RegistryImporter())->run(),
            $this->isKubernetes() => (new KubernetesImporter())->import($this),
            $this->isTraefik() => (new TraefikReader())->read($this),
            $this->isAgent()   => (new AgentInventoryImporter())->import($this),
            $this->isProxmox() => (new ProxmoxImporter())->import($this),
            $this->isFalco()   => (new FalcoImporter())->import($this),
            default           => (new Importer())->import($this),
        };
    }

    /**
     * Message du compte rendu d'un import, selon le type de connexion.
     *
     * @param array<string, mixed> $report
     */
    public function importMessage(array $report): string
    {
        $errors = is_array($report['errors'] ?? null) ? $report['errors'] : [];
        if ((int) $report['status'] === self::STATUS_ERROR && $errors !== []) {
            $code = (string) ($errors[0]['code'] ?? '');

            return sprintf(__('Échec : %s', 'dockerinventory'), self::errorLabels()[$code] ?? $code);
        }
        if ($this->isHarbor() || $this->isTagRegistry()) {
            return self::registryMessage($report, (int) $this->getID());
        }
        if ($this->isKubernetes()) {
            return self::kubernetesMessage($report);
        }
        if ($this->isTraefik()) {
            return self::traefikMessage($report);
        }
        if ($this->isAgent()) {
            return self::agentMessage($report);
        }
        if ($this->isProxmox()) {
            return ProxmoxImporter::message($report);
        }
        if ($this->isFalco()) {
            return FalcoImporter::message($report);
        }
        if ($this->isWud()) {
            return sprintf(
                '%s%s',
                $this->wudMessage($report),
                self::ticketsMessage(is_array($report['tickets'] ?? null) ? $report['tickets'] : [])
            );
        }

        return sprintf(
            __(
                'Lecture terminée (%1$s) : %2$d stacks, %3$d services, %4$d retirés, %5$d nœuds ou hôtes.',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($report['stacks'] ?? 0),
            (int) ($report['services'] ?? 0),
            (int) ($report['retired'] ?? 0),
            (int) ($report['nodes'] ?? 0)
        ) . self::warningsMessage($report) . self::envTicketsMessage($report) . ServiceSizing::metricsMessage($report);
    }

    /**
     * Fin du message d'un import Portainer : ses avertissements (compte sans droits...), s'il y en a.
     *
     * @param array<string, mixed> $report
     */
    public static function warningsMessage(array $report): string
    {
        $message = '';
        foreach (is_array($report['warnings'] ?? null) ? $report['warnings'] : [] as $warning) {
            $code = is_array($warning) ? (string) ($warning['code'] ?? '') : '';
            $endpoint = is_array($warning) ? (string) ($warning['endpoint'] ?? '') : '';
            $label = self::warningLabels()[$code] ?? $code;
            $message .= ' ' . ($endpoint !== '' ? $endpoint . ' : ' . $label : $label);
        }

        return $message;
    }

    /**
     * Message du compte rendu d'un import Kubernetes.
     *
     * @param array<string, mixed> $report
     */
    public static function kubernetesMessage(array $report): string
    {
        $message = __(
            'Lecture terminée (%1$s) : %2$d namespaces, %3$d applications, %4$d services, %5$d retirés, %6$d nœuds.',
            'dockerinventory'
        );

        return sprintf(
            $message,
            self::statusLabel((int) $report['status']),
            (int) ($report['namespaces'] ?? 0),
            (int) ($report['stacks'] ?? 0),
            (int) ($report['services'] ?? 0),
            (int) ($report['retired'] ?? 0),
            (int) ($report['nodes'] ?? 0)
        ) . self::warningsMessage($report) . self::errorsMessage($report) . self::envTicketsMessage($report)
            . ServiceSizing::metricsMessage($report);
    }

    /**
     * Fin du message d'un import : tickets « secret en clair » (#200), s'il y en a.
     *
     * @param array<string, mixed> $report
     */
    public static function envTicketsMessage(array $report): string
    {
        $tickets = is_array($report['tickets'] ?? null) ? $report['tickets'] : [];
        $created = (int) ($tickets['created'] ?? 0);
        $followups = (int) ($tickets['followups'] ?? 0);

        return $created === 0 && $followups === 0 ? '' : ' ' . sprintf(
            __('Tickets de secrets en clair : %1$d créé(s), %2$d suivi(s) ajouté(s).', 'dockerinventory'),
            $created,
            $followups
        );
    }

    /**
     * Couleur de la pastille d'un état de lecture (STATUS_*).
     */
    public static function statusColor(int $status): string
    {
        return [
            self::STATUS_NEVER   => 'secondary',
            self::STATUS_OK      => 'success',
            self::STATUS_PARTIAL => 'warning',
            self::STATUS_ERROR   => 'danger',
            self::STATUS_WARNING => 'warning',
        ][$status] ?? 'secondary';
    }

    /**
     * Message d'une lecture sur clic (droits, accès, rapports) : échec et sa cause, sinon état,
     * compteurs dans l'ordre de $keys, avertissements et erreurs.
     *
     * @param array<string, mixed> $report
     * @param list<string> $keys Compteurs de $report['counts'], dans l'ordre du format.
     */
    private static function readMessage(array $report, string $format, array $keys): string
    {
        $errors = is_array($report['errors'] ?? null) ? $report['errors'] : [];
        if ((int) ($report['status'] ?? 0) === self::STATUS_ERROR && $errors !== []) {
            $code = (string) ($errors[0]['code'] ?? '');

            return sprintf(__('Échec : %s', 'dockerinventory'), self::errorLabels()[$code] ?? $code);
        }
        $counts = is_array($report['counts'] ?? null) ? $report['counts'] : [];
        $values = array_map(static fn (string $key): int => (int) ($counts[$key] ?? 0), $keys);

        return sprintf($format, self::statusLabel((int) ($report['status'] ?? 0)), ...$values)
            . self::warningsMessage($report) . self::errorsMessage($report);
    }

    /**
     * Message de la lecture des rapports de Trivy Operator d'un cluster (#89, TrivyOperatorReader).
     *
     * @param array<string, mixed> $report
     */
    public static function trivyMessage(array $report): string
    {
        return self::readMessage(
            $report,
            __(
                'Rapports de Trivy Operator lus (%1$s) : %2$d images analysées, dont %3$d avec une '
                . 'vulnérabilité critique ; %4$d analyses retirées.',
                'dockerinventory'
            ),
            ['images', 'critical', 'removed']
        );
    }

    /**
     * Message du compte rendu de la source « Inventaire de l'agent GLPI » (#184).
     *
     * @param array<string, mixed> $report
     */
    public static function agentMessage(array $report): string
    {
        return sprintf(
            __(
                'Lecture terminée (%1$s) : %2$d conteneurs sur %3$d ordinateurs, '
                . '%4$d déjà connus d’une autre source, %5$d retirés.',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($report['services'] ?? 0),
            (int) ($report['hosts'] ?? 0),
            (int) ($report['duplicates'] ?? 0),
            (int) ($report['retired'] ?? 0)
        ) . self::warningsMessage($report);
    }

    /**
     * Contrôle de la source « Inventaire de l'agent GLPI » affiché sous son formulaire (#184) :
     * réglages de l'inventaire de GLPI, ordinateurs créés pour des conteneurs, règle proposée.
     *
     * @return array<string, mixed>
     */
    private function agentControl(): array
    {
        global $CFG_GLPI;

        $root = (string) $CFG_GLPI['root_doc'];

        return AgentInventoryImporter::inventorySettings() + [
            'computers'      => AgentInventoryImporter::containerComputers($this),
            'computers_max'  => AgentInventoryImporter::COMPUTERS_MAX,
            // Administration > Inventaire (même adresse sous GLPI 11 et 12).
            'inventory_url'  => $root . '/Inventory/Configuration',
            'rules_url'      => \RuleImportAsset::getSearchURL(),
            'can_rules'      => (bool) Session::haveRight(\RuleImportAsset::$rightname, UPDATE),
            'can_inventory'  => (bool) Session::haveRight(\Glpi\Inventory\Conf::$rightname, READ),
        ];
    }

    /**
     * Message de la lecture des droits d'un cluster Kubernetes (#90, RbacReader).
     *
     * @param array<string, mixed> $report
     */
    public static function rbacMessage(array $report): string
    {
        return self::readMessage(
            $report,
            __(
                'Droits lus (%1$s) : %2$d liaisons dont %3$d à privilèges, %4$d comptes de service à revoir, '
                . '%5$d écarts.',
                'dockerinventory'
            ),
            ['bindings', 'privileged', 'service_accounts', 'findings']
        );
    }

    /**
     * Message de la lecture des accès d'un serveur Portainer (#81, PortainerAccessReader).
     *
     * @param array<string, mixed> $report
     */
    public static function portainerAccessMessage(array $report): string
    {
        return self::readMessage(
            $report,
            __(
                'Accès lus (%1$s) : %2$d utilisateurs dont %3$d administrateurs, %4$d comptes locaux, '
                . '%5$d jetons d’API inutilisés.',
                'dockerinventory'
            ),
            ['users', 'admins', 'local', 'idle_tokens']
        );
    }

    /**
     * Fin du message d'un import partiel : ses erreurs, ressource par ressource.
     *
     * @param array<string, mixed> $report
     */
    public static function errorsMessage(array $report): string
    {
        if ((int) ($report['status'] ?? 0) !== self::STATUS_PARTIAL) {
            return '';
        }
        $message = '';
        foreach (is_array($report['errors'] ?? null) ? $report['errors'] : [] as $error) {
            $code = is_array($error) ? (string) ($error['code'] ?? '') : '';
            $endpoint = is_array($error) ? (string) ($error['endpoint'] ?? '') : '';
            $label = self::errorLabels()[$code] ?? $code;
            $message .= ' ' . ($endpoint !== '' ? $endpoint . ' : ' . $label : $label);
        }

        return $message;
    }

    /**
     * Avertissements d'un import Portainer (Importer::WARNING_*) ou Kubernetes.
     *
     * @return array<string, string>
     */
    public static function warningLabels(): array
    {
        return [
            Importer::WARNING_NO_ENDPOINT => __(
                'Le compte ne voit aucun environnement : vérifiez ses accès dans Portainer (voir le guide).',
                'dockerinventory'
            ),
            Importer::WARNING_HIDDEN => __(
                'Portainer annonce des services ou des conteneurs que ce compte ne voit pas.',
                'dockerinventory'
            ) . ' ' . __(
                "Rien n'a été retiré ici : vérifiez les accès du compte dans Portainer (voir le guide).",
                'dockerinventory'
            ),
            Importer::WARNING_ENGINE_EMPTY => __(
                "Aucun élément trouvé alors que la dernière lecture en trouvait : rien n'a été retiré.",
                'dockerinventory'
            ) . ' ' . __('Vérifiez l’adresse du moteur et son proxy.', 'dockerinventory'),
            Importer::WARNING_EMPTY_KEPT => __(
                "Aucun élément trouvé alors que la dernière lecture en trouvait : rien n'a été retiré.",
                'dockerinventory'
            ) . ' ' . __('Vérifiez les accès du compte dans Portainer (voir le guide).', 'dockerinventory'),
            KubernetesImporter::WARNING_NO_NAMESPACE => __(
                'Le compte ne voit aucun namespace : vérifiez son ClusterRole (voir le guide).',
                'dockerinventory'
            ),
            KubernetesImporter::WARNING_FORBIDDEN => __(
                'Lecture refusée au compte de service (403) : rien n’en a été retiré.',
                'dockerinventory'
            ) . ' ' . __('Vérifiez son ClusterRole (voir le guide).', 'dockerinventory'),
            KubernetesImporter::WARNING_EMPTY_KEPT => __(
                "Aucune charge trouvée alors que la dernière lecture en trouvait : rien n'a été retiré.",
                'dockerinventory'
            ) . ' ' . __('Vérifiez les droits du compte de service (voir le guide).', 'dockerinventory'),
            KubernetesImporter::WARNING_INCOMPLETE => __(
                'Liste trop longue, lue en partie : rien n’en a été retiré.',
                'dockerinventory'
            ),
            AgentInventoryImporter::WARNING_IMPORT_VM_OFF => __(
                'L’option « Importer les machines virtuelles » de l’inventaire de GLPI est désactivée : '
                . 'les conteneurs ne sont plus mis à jour, rien n’a été retiré.',
                'dockerinventory'
            ),
            AgentInventoryImporter::WARNING_VM_COMPUTERS => __(
                'Des ordinateurs ont été créés pour des conteneurs : voir le contrôle sous la connexion.',
                'dockerinventory'
            ),
            TrivyOperatorReader::ERROR_NOT_INSTALLED => __(
                'Rapports absents du cluster (404) : cette partie de Trivy Operator n’est pas installée.',
                'dockerinventory'
            ),
            TrivyOperatorReader::WARNING_SKIPPED => __(
                'Des rapports de Trivy Operator ont été ignorés : image analysée illisible ou trop de vulnérabilités.',
                'dockerinventory'
            ),
            PortainerAccessReader::WARNING_FORBIDDEN => __(
                'Lecture refusée par Portainer (403) : revue faite sans cette liste.',
                'dockerinventory'
            ),
            PortainerAccessReader::WARNING_PARTIAL_USERS => __(
                'Le jeton n’est pas celui d’un administrateur : Portainer ne lui montre qu’une partie des '
                . 'utilisateurs.',
                'dockerinventory'
            ),
        ] + HelmException::labels() + ProxmoxImporter::warningLabels();
    }

    /**
     * Fin du message d'une lecture : tickets créés et suivis ajoutés, s'il y en a.
     *
     * @param array<string, mixed> $tickets
     */
    public static function ticketsMessage(array $tickets): string
    {
        $created = (int) ($tickets['created'] ?? 0);
        $followups = (int) ($tickets['followups'] ?? 0);
        if ($created === 0 && $followups === 0) {
            return '';
        }

        return ' ' . sprintf(
            __('Tickets de mise à jour : %1$d créé(s), %2$d suivi(s) ajouté(s).', 'dockerinventory'),
            $created,
            $followups
        );
    }

    /**
     * @param array<string, mixed> $report
     */
    private function wudMessage(array $report): string
    {
        return sprintf(
            __(
                'Lecture de WUD terminée (%1$s) : %2$d conteneurs, %3$d services suivis, %4$d sans service.',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($report['containers'] ?? 0),
            (int) ($report['services'] ?? 0),
            (int) ($report['unmatched'] ?? 0)
        );
    }

    /**
     * Message du compte rendu de la vérification des registres.
     *
     * @param array<string, mixed> $report
     */
    public static function registryMessage(array $report, int $harborId = 0): string
    {
        $tickets = self::ticketsMessage(is_array($report['tickets'] ?? null) ? $report['tickets'] : []);
        // #129 : aucun service vérifié, dire pourquoi et quoi faire plutôt que des compteurs à zéro.
        $reason = (string) ($report['reason'] ?? '');
        if ($reason === RegistryImporter::REASON_NO_SERVICE) {
            return implode(' ', [
                __('Rien à vérifier : aucun service de l’inventaire n’a d’image.', 'dockerinventory'),
                __('La vérification lit les tags des images des services inventoriés.', 'dockerinventory'),
                __('Ajoutez une connexion Portainer, Docker ou Kubernetes et lisez-la d’abord.', 'dockerinventory'),
                __('Images et vulnérabilités de Harbor : « Lire Harbor maintenant ».', 'dockerinventory'),
            ]);
        }
        if ($reason === RegistryImporter::REASON_ALL_WUD) {
            return implode(' ', [
                sprintf(
                    __('Rien à vérifier : les %d services avec une image sont suivis par WUD.', 'dockerinventory'),
                    (int) ($report['wud_covered'] ?? 0)
                ),
                __('Leurs versions viennent de What’s Up Docker, pas du registre.', 'dockerinventory'),
            ]);
        }
        $message = sprintf(
            __(
                'Registres lus (%1$s) : %2$d versions trouvées, %3$d non suivables, %4$d non vérifiées, %5$d requêtes.',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($report['checked'] ?? 0),
            (int) ($report['untrackable'] ?? 0),
            (int) ($report['not_checked'] ?? 0),
            (int) ($report['requests'] ?? 0)
        );
        $wud = (int) ($report['wud_covered'] ?? 0);
        if ($wud > 0) {
            $message .= ' ' . sprintf(__('%d services suivis par WUD laissés à WUD.', 'dockerinventory'), $wud);
        }
        foreach (self::unusedHarborHosts($report, $harborId) as $host) {
            $message .= ' ' . sprintf(
                __('Aucun service n’utilise une image de %s/.', 'dockerinventory'),
                $host
            ) . ' ' . __(
                'Vérifiez « Hôte dans les images » et l’entité de la connexion.',
                'dockerinventory'
            );
        }

        return $message . $tickets;
    }

    /**
     * Hôtes des connexions Harbor qu'aucun service n'utilise (#129) : celle-ci seulement si $harborId,
     * sinon toutes celles du compte rendu.
     *
     * @param array<string, mixed> $report
     * @return list<string>
     */
    public static function unusedHarborHosts(array $report, int $harborId = 0): array
    {
        $hosts = [];
        foreach (is_array($report['harbors'] ?? null) ? $report['harbors'] : [] as $id => $harbor) {
            if (($harborId > 0 && (int) $id !== $harborId) || !is_array($harbor)) {
                continue;
            }
            if ((int) ($harbor['services'] ?? 0) === 0 && (string) ($harbor['host'] ?? '') !== '') {
                $hosts[] = (string) $harbor['host'];
            }
        }

        return array_values(array_unique($hosts));
    }

    /**
     * « Tester la connexion » d'un registre : GET /v2/ avec le compte, ou un jeton anonyme sans compte.
     *
     * @return array{ok: bool, message: string}
     */
    public function testHarborConnection(?RegistryClient $client = null, ?HarborClient $api = null): array
    {
        // Client du registre fourni (tests) sans client de l'API : l'API n'est pas appelée.
        $api ??= $client === null ? $this->getHarborClient() : null;
        $client ??= $this->getRegistryClient();
        try {
            $client->ping();
        } catch (RegistryException $e) {
            $code = $e->getMessage();
            // Sans compte, un refus (401) signifie que le registre exige un compte robot (#134).
            $code = $client->isMissingCredentials($code) ? RegistryException::NO_CREDENTIALS : $code;

            return ['ok' => false, 'message' => self::errorLabels()[$code] ?? $code];
        }
        $message = $client->hasCredentials()
            ? __('Connexion réussie : le registre accepte ce compte.', 'dockerinventory')
            : __(
                'Connexion réussie : registre joignable sans compte (images publiques seulement).',
                'dockerinventory'
            );
        if ($api !== null) {
            try {
                $message .= ' ' . sprintf(
                    __('API de Harbor : %d projet(s) visible(s) avec ce compte.', 'dockerinventory'),
                    count($api->projects()['items'])
                );
            } catch (RegistryException $e) {
                $message .= ' ' . sprintf(
                    __('API de Harbor non lue (projets, analyses) : %s', 'dockerinventory'),
                    self::errorLabels()[$e->getMessage()] ?? $e->getMessage()
                );
            }
        }

        return ['ok' => true, 'message' => $message];
    }

    /**
     * « Tester la connexion » Kubernetes : version du cluster, namespaces visibles, et chaque liste
     * que l'import lit (une requête limit=1 par ressource). Avertissement, et non succès, si le
     * compte ne voit aucun namespace ou ne peut pas lire une ressource.
     *
     * @return array{ok: bool, message: string, warning?: bool}
     */
    public function testKubernetesConnection(?KubernetesClient $client = null): array
    {
        $client ??= $this->getKubernetesClient();
        try {
            $version = $client->version();
            $forbidden = [];
            $namespaces = 0;
            if ($client->canList('namespaces')) {
                $namespaces = count($client->list('namespaces')['items']);
            } else {
                $forbidden[] = 'namespaces';
            }
            foreach (array_keys(KubernetesClient::RESOURCES) as $resource) {
                if ($resource !== 'namespaces' && !$client->canList($resource)) {
                    $forbidden[] = $resource;
                }
            }
        } catch (KubernetesException $e) {
            return ['ok' => false, 'message' => self::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }
        $message = sprintf(
            __('Connexion réussie : Kubernetes %1$s, %2$d namespace(s) visible(s) avec ce jeton.', 'dockerinventory'),
            $version !== '' ? $version : '?',
            $namespaces
        );
        if ($forbidden === [] && $namespaces > 0) {
            return ['ok' => true, 'warning' => false, 'message' => $message];
        }
        $checks = [];
        if ($namespaces === 0 && !in_array('namespaces', $forbidden, true)) {
            $checks[] = self::warningLabels()[KubernetesImporter::WARNING_NO_NAMESPACE];
        }
        if ($forbidden !== []) {
            $checks[] = sprintf(
                __('Lecture refusée (403) : %s. Complétez le ClusterRole (voir le guide).', 'dockerinventory'),
                implode(', ', $forbidden)
            );
        }

        return [
            'ok'      => true,
            'warning' => true,
            'message' => sprintf(
                __('Connexion établie, mais à vérifier : %s', 'dockerinventory'),
                $message . ' ' . implode(' ', $checks)
            ),
        ];
    }

    /**
     * Message de la lecture d'une API Traefik.
     *
     * @param array<string, mixed> $report
     */
    public static function traefikMessage(array $report): string
    {
        $counts = is_array($report['counts'] ?? null) ? $report['counts'] : [];
        $flagged = 0;
        foreach (TraefikMapper::CHECKS as $check) {
            $flagged += (int) ($counts[$check] ?? 0);
        }

        return sprintf(
            __(
                'Traefik lu (%1$s) : %2$d route(s), %3$d signalement(s), %4$d déclarée(s) non appliquée(s).',
                'dockerinventory'
            ),
            self::statusLabel((int) $report['status']),
            (int) ($counts['routes'] ?? 0),
            $flagged,
            (int) ($counts['not_applied'] ?? 0)
        );
    }

    /**
     * Libellés des rapprochements et des signalements de la lecture de Traefik.
     *
     * @return array{matches: array<string, string>, checks: array<string, string>}
     */
    public static function traefikLabels(): array
    {
        return [
            'matches' => [
                TraefikMapper::MATCH_DECLARED => __('Conforme aux étiquettes', 'dockerinventory'),
                TraefikMapper::MATCH_DIFFERS => __('Différente des étiquettes', 'dockerinventory'),
                TraefikMapper::MATCH_NOT_INVENTORIED => __('Service non inventorié', 'dockerinventory'),
                TraefikMapper::MATCH_OTHER_PROVIDER => __('Hors étiquettes Docker', 'dockerinventory'),
                TraefikMapper::MATCH_INTERNAL => __('Interne à Traefik', 'dockerinventory'),
            ],
            'checks' => [
                TraefikMapper::CHECK_DASHBOARD => __(
                    'Tableau de bord ou API de Traefik sans authentification',
                    'dockerinventory'
                ),
                TraefikMapper::CHECK_NO_TLS => __('Route publique sans TLS ni redirection HTTPS', 'dockerinventory'),
                TraefikMapper::CHECK_NO_AUTH => __("Route d'administration sans authentification", 'dockerinventory'),
                TraefikMapper::CHECK_NO_HEADERS => __('Route publique sans en-têtes de sécurité', 'dockerinventory'),
            ],
        ];
    }

    /**
     * « Tester la connexion » d'une API Traefik : version et nombre de routes HTTP.
     *
     * @return array{ok: bool, message: string}
     */
    public function testTraefikConnection(?TraefikClient $client = null): array
    {
        $client ??= $this->getTraefikClient();
        try {
            $version = $client->version();
            $routers = $client->listOf('/api/http/routers');
        } catch (TraefikException $e) {
            return ['ok' => false, 'message' => self::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }

        return [
            'ok'      => true,
            'message' => sprintf(
                __('Connexion réussie : Traefik %1$s, %2$d route(s) HTTP.', 'dockerinventory'),
                $version !== '' ? $version : '?',
                count($routers)
            ),
        ];
    }

    /**
     * « Tester la connexion » WUD : version de WUD et nombre de conteneurs suivis.
     *
     * @return array{ok: bool, message: string}
     */
    public function testWudConnection(?WudClient $client = null): array
    {
        $client ??= $this->getWudClient();
        try {
            $version = $client->version();
            $containers = $client->containers();
        } catch (WudException $e) {
            return ['ok' => false, 'message' => self::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }

        return [
            'ok'      => true,
            'message' => sprintf(
                __('Connexion réussie : WUD %1$s, %2$d conteneur(s) suivi(s).', 'dockerinventory'),
                $version !== '' ? $version : '?',
                count($containers)
            ),
        ];
    }

    /**
     * « Tester la connexion » : liste des environnements Portainer (ou appel à WUD). Avertissement
     * (warning) si le compte ne voit aucun environnement, ou rien d'un environnement que Portainer
     * annonce peuplé.
     *
     * @return array{ok: bool, message: string, warning?: bool}
     */
    public function testConnection(?PortainerClient $client = null): array
    {
        if ($this->isWud()) {
            return $this->testWudConnection();
        }
        if ($this->isTraefik()) {
            return $this->testTraefikConnection();
        }
        if ($this->isHarbor()) {
            return $this->testHarborConnection();
        }
        if ($this->isTagRegistry()) {
            return $this->testHarborConnection($this->getRegistryClient());
        }
        if ($this->isKubernetes()) {
            return $this->testKubernetesConnection();
        }
        if ($this->isAgent()) {
            return AgentInventoryImporter::test($this);
        }
        if ($this->isProxmox()) {
            return ProxmoxImporter::test($this->getProxmoxClient());
        }
        if ($this->isFalco()) {
            return FalcoImporter::test($this->getFalcoClient());
        }
        if ($this->isDocker()) {
            return EngineConnection::test($this->getEngineClient());
        }
        $client ??= $this->getClient();
        try {
            $endpoints = $client->endpoints();
        } catch (PortainerException $e) {
            return ['ok' => false, 'message' => self::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }
        if ($endpoints === []) {
            return [
                'ok'      => true,
                'warning' => true,
                'message' => sprintf(
                    __('Connexion établie, mais à vérifier : %s', 'dockerinventory'),
                    self::warningLabels()[Importer::WARNING_NO_ENDPOINT]
                ),
            ];
        }

        $hidden = [];
        foreach ($endpoints as $endpoint) {
            $counts = PortainerMapper::snapshotCounts($endpoint);
            $id = (int) ($endpoint['Id'] ?? 0);
            if (
                $counts === null
                || $id <= 0
                || !in_array((int) ($endpoint['Type'] ?? 0), PortainerMapper::DOCKER_ENDPOINT_TYPES, true)
            ) {
                continue;
            }
            try {
                $visible = count($counts['swarm'] ? $client->services($id) : $client->containers($id));
            } catch (PortainerException) {
                // Environnement injoignable : signalé par l'import, pas par ce test.
                continue;
            }
            if (PortainerMapper::resourcesHidden($endpoint, $counts['swarm'], $visible)) {
                $hidden[] = is_scalar($endpoint['Name'] ?? null) ? (string) $endpoint['Name'] : (string) $id;
            }
        }
        $message = sprintf(
            __('Connexion réussie : %d environnement(s) Portainer visible(s) avec cette clé.', 'dockerinventory'),
            count($endpoints)
        );
        if ($hidden === []) {
            return ['ok' => true, 'warning' => false, 'message' => $message];
        }

        return [
            'ok'      => true,
            'warning' => true,
            'message' => $message . ' ' . sprintf(
                __('À vérifier (%1$s) : %2$s', 'dockerinventory'),
                implode(', ', $hidden),
                self::warningLabels()[Importer::WARNING_HIDDEN]
            ),
        ];
    }

    /**
     * Colonnes à ajouter à l'enregistrement d'une lecture : la date du dernier import réussi (#10)
     * avance seulement si la lecture a réussi, même en partie.
     *
     * @return array<string, string>
     */
    public static function successValues(int $status, string $now): array
    {
        if (!in_array($status, self::SUCCESS_STATUSES, true) || !self::hasSuccessDate()) {
            return [];
        }

        return ['last_success_date' => $now];
    }

    /**
     * La colonne existe-t-elle ? Absente tant que la mise à jour du plugin n'a pas été lancée.
     */
    public static function hasSuccessDate(): bool
    {
        global $DB;

        return $DB->fieldExists(self::getTable(), 'last_success_date');
    }

    /**
     * Sources visibles dans les entités actives, pour les écrans d'usage de Parc > Inventaire Docker
     * (#118) : bloc « Sources » des Services, lecture de Harbor, routes Traefik de l'Exposition.
     * Ni adresse ni identifiant : nom, type, état et date des deux dernières lectures (import ou
     * vérification ; projets, artefacts et analyses pour Harbor), compte rendu décodé.
     *
     * @param list<string> $types Types retenus, tous si vide.
     * @return list<array<string, mixed>>
     */
    public static function sourceRows(array $types = []): array
    {
        global $DB;

        $where = (new \DbUtils())->getEntitiesRestrictCriteria(self::getTable(), '', '', true);
        if ($types !== []) {
            $where['type'] = $types;
        }
        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'name', 'type', 'is_active', 'last_import_date', 'last_import_status',
                    'last_import_report', 'last_scan_date', 'last_scan_status',
                    ...(self::hasSuccessDate() ? ['last_success_date'] : []),
                ],
                'FROM'   => self::getTable(),
                'WHERE'  => $where,
                'ORDER'  => ['type', 'name'],
            ]) as $row
        ) {
            $status = (int) $row['last_import_status'];
            $scanStatus = (int) ($row['last_scan_status'] ?? 0);
            $report = json_decode((string) ($row['last_import_report'] ?? ''), true);
            $rows[] = [
                'id'           => (int) $row['id'],
                'name'         => (string) $row['name'],
                'type'         => (string) $row['type'],
                'type_label'   => self::typeLabels()[(string) $row['type']] ?? (string) $row['type'],
                'is_active'    => (bool) $row['is_active'],
                'date'         => (string) ($row['last_import_date'] ?? ''),
                'success_date' => (string) ($row['last_success_date'] ?? ''),
                'status'       => $status,
                'status_label' => self::statusLabel($status),
                'status_color' => self::statusColor($status),
                'scan_date'    => (string) ($row['last_scan_date'] ?? ''),
                'scan_label'   => self::statusLabel($scanStatus),
                'scan_color'   => self::statusColor($scanStatus),
                'report'       => is_array($report) ? $report : null,
            ];
        }

        return $rows;
    }

    public static function statusLabel(int $status): string
    {
        return match ($status) {
            self::STATUS_OK      => __('Réussi', 'dockerinventory'),
            self::STATUS_PARTIAL => __('Partiel', 'dockerinventory'),
            self::STATUS_ERROR   => __('Échec', 'dockerinventory'),
            self::STATUS_WARNING => __('Avertissement', 'dockerinventory'),
            default              => __('Jamais lancé', 'dockerinventory'),
        };
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            PortainerException::UNAUTHORIZED => __("Clé d'API refusée par Portainer (401).", 'dockerinventory'),
            PortainerException::FORBIDDEN => __('Accès refusé par Portainer (403) pour cette clé.', 'dockerinventory'),
            PortainerException::NOT_FOUND => __("Adresse introuvable (404) : vérifier l'adresse.", 'dockerinventory'),
            PortainerException::NOT_SWARM => __("Cet environnement n'est pas un cluster Swarm.", 'dockerinventory'),
            PortainerException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            PortainerException::UNEXPECTED => __("Réponse inattendue : est-ce bien Portainer ?", 'dockerinventory'),
            PortainerException::UNREACHABLE => __('Portainer injoignable (réseau, certificat...).', 'dockerinventory'),
            WudException::UNAUTHORIZED => __('Identifiants refusés par WUD (401).', 'dockerinventory'),
            TraefikException::UNAUTHORIZED => __('Identifiants ou jeton refusés par Traefik (401).', 'dockerinventory'),
            TraefikException::FORBIDDEN => __('Accès refusé par Traefik (403).', 'dockerinventory'),
            TraefikException::NOT_FOUND => __(
                "API introuvable (404) : l'API de Traefik est-elle activée ?",
                'dockerinventory'
            ),
            TraefikException::SERVER_ERROR => __('Traefik a répondu par une erreur interne (5xx).', 'dockerinventory'),
            TraefikException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            TraefikException::UNEXPECTED => __(
                "Réponse inattendue : est-ce bien l'API de Traefik ?",
                'dockerinventory'
            ),
            TraefikException::UNREACHABLE => __(
                'Traefik injoignable (réseau, certificat, délai...).',
                'dockerinventory'
            ),
            WudException::FORBIDDEN => __('Accès refusé par WUD (403).', 'dockerinventory'),
            WudException::NOT_FOUND => __("Adresse introuvable (404) : vérifier l'adresse.", 'dockerinventory'),
            WudException::SERVER_ERROR => __('WUD a répondu par une erreur interne (5xx).', 'dockerinventory'),
            WudException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            WudException::UNEXPECTED => __("Réponse inattendue : est-ce bien What's Up Docker ?", 'dockerinventory'),
            WudException::UNREACHABLE => __('WUD injoignable (réseau, certificat, délai...).', 'dockerinventory'),
            Http::URL_NOT_ALLOWED => Http::urlNotAllowedLabel(),
        ] + EngineException::labels()
            + ProxmoxImporter::errorLabels() + FalcoImporter::errorLabels() + self::kubernetesErrorLabels()
            + self::registryErrorLabels();
    }

    /**
     * Erreurs d'un appel à l'API Kubernetes (KubernetesException).
     *
     * @return array<string, string>
     */
    public static function kubernetesErrorLabels(): array
    {
        return [
            TrivyOperatorReader::ERROR_NOT_INSTALLED => __(
                'Trivy Operator n’est pas installé dans ce cluster (ressource VulnerabilityReport absente, 404).',
                'dockerinventory'
            ),
            KubernetesException::UNAUTHORIZED => __(
                'Jeton refusé par le cluster (401) : jeton expiré ou compte de service supprimé ?',
                'dockerinventory'
            ),
            KubernetesException::FORBIDDEN => __(
                'Lecture refusée au compte de service (403) : vérifiez son ClusterRole (voir le guide).',
                'dockerinventory'
            ),
            KubernetesException::NOT_FOUND => __(
                "Adresse introuvable (404) : indiquer l'adresse de l'API du cluster (port 6443 en général).",
                'dockerinventory'
            ),
            KubernetesException::EXPIRED => __(
                'Liste modifiée pendant la lecture (410) : nouvel essai à la prochaine lecture.',
                'dockerinventory'
            ),
            KubernetesException::RATE_LIMITED => __(
                "Limite de requêtes de l'API atteinte (429) : la suite est lue la prochaine fois.",
                'dockerinventory'
            ),
            KubernetesException::SERVER_ERROR => __(
                "L'API du cluster a répondu par une erreur interne (5xx).",
                'dockerinventory'
            ),
            KubernetesException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            KubernetesException::CERTIFICATE => __(
                "Certificat du cluster non reconnu : coller le certificat d'autorité du cluster (voir le guide).",
                'dockerinventory'
            ),
            KubernetesException::UNEXPECTED => __(
                "Réponse inattendue : est-ce bien l'API d'un cluster Kubernetes ?",
                'dockerinventory'
            ),
            KubernetesException::UNREACHABLE => __('Cluster injoignable (réseau, nom, délai...).', 'dockerinventory'),
        ];
    }

    /**
     * Raisons d'une version non vérifiée par un registre (et erreurs du test de Harbor).
     *
     * @return array<string, string>
     */
    public static function registryErrorLabels(): array
    {
        return [
            RegistryException::UNAUTHORIZED => __('Compte refusé par le registre (401).', 'dockerinventory'),
            RegistryException::FORBIDDEN => __('Accès refusé par le registre (403).', 'dockerinventory'),
            RegistryException::NOT_FOUND => __('Image introuvable dans le registre, ou privée.', 'dockerinventory'),
            RegistryException::RATE_LIMITED => __(
                'Limite de requêtes du registre atteinte (429) : nouvel essai plus tard.',
                'dockerinventory'
            ),
            RegistryException::SERVER_ERROR => __(
                'Le registre a répondu par une erreur interne (5xx).',
                'dockerinventory'
            ),
            RegistryException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            RegistryException::UNEXPECTED => __('Réponse inattendue du registre.', 'dockerinventory'),
            RegistryException::UNREACHABLE => __(
                'Registre injoignable (réseau, certificat, délai...).',
                'dockerinventory'
            ),
            RegistryException::UNKNOWN_REGISTRY => __(
                'Registre sans connexion : ni Docker Hub, ni un registre déclaré (Harbor, GitLab, GHCR).',
                'dockerinventory'
            ),
            RegistryException::NO_CREDENTIALS => __(
                'Image privée : renseigner un compte en lecture sur la connexion du registre.',
                'dockerinventory'
            ),
            RegistryException::SKIPPED => __(
                'Registre non interrogé cette fois (limite ou réseau) : nouvel essai plus tard.',
                'dockerinventory'
            ),
            RegistryException::OTHER_AUTHORITY => __(
                'Compte non envoyé : le registre demande un jeton à un autre serveur que l’adresse saisie.',
                'dockerinventory'
            ),
            RegistryException::TOO_MANY_TAGS => __(
                'Trop de tags pour cette image (plus de 10 000) : dernière version non cherchée.',
                'dockerinventory'
            ),
        ];
    }

    /**
     * @param array<string, mixed> $input
     */
    private function hasRegistryHost(array $input, bool $isNew): bool
    {
        return ($input['registry_host'] ?? ($isNew ? '' : (string) ($this->fields['registry_host'] ?? ''))) !== '';
    }

    private function urlErrorLabel(string $error): string
    {
        return match ($error) {
            UrlPolicy::ERROR_HTTPS_REQUIRED => __('HTTPS obligatoire (sauf « Utiliser HTTP »).', 'dockerinventory'),
            UrlPolicy::ERROR_CREDENTIALS => __("L'adresse ne doit pas contenir d'identifiants.", 'dockerinventory'),
            default => sprintf(__('Adresse invalide (exemple : %s).', 'dockerinventory'), $this->exampleUrl()),
        };
    }

    private function exampleUrl(): string
    {
        return match (true) {
            $this->isWud()    => 'https://wud.exemple.test:3000',
            $this->isHarbor() => 'https://harbor.exemple.test',
            ($this->fields['type'] ?? '') === self::TYPE_GITLAB => 'https://gitlab.exemple.test',
            ($this->fields['type'] ?? '') === self::TYPE_GHCR => 'https://ghcr.io',
            $this->isKubernetes() => 'https://kubernetes.exemple.test:6443',
            $this->isTraefik() => 'https://traefik.exemple.test',
            $this->isProxmox() => 'https://proxmox.exemple.test:8006',
            $this->isFalco() => 'https://falco.exemple.test:2802',
            $this->isDocker() => 'https://docker.exemple.test:2376',
            default           => 'https://portainer.exemple.test:9443',
        };
    }

    /** Nom d'hôte d'exemple, sans schéma ni port, pour le message d'un hôte refusé. */
    private function exampleHost(): string
    {
        return (string) parse_url($this->exampleUrl(), PHP_URL_HOST);
    }

    /**
     * @return array{description: string}
     */
    public static function cronInfo(string $name): array
    {
        if ($name === Install\Installer::CRON_REGISTRY) {
            return ['description' => __(
                'Dernières versions dans les registres (Docker Hub, Harbor, GitLab, GHCR) pour les services sans WUD',
                'dockerinventory'
            )];
        }
        if ($name === Install\Installer::CRON_HARBOR) {
            return ['description' => __(
                'Projets, artefacts et analyses de vulnérabilités depuis Harbor',
                'dockerinventory'
            )];
        }
        if ($name === Install\Installer::CRON_KUBERNETES) {
            return ['description' => __(
                'Import des namespaces, charges de travail et nœuds depuis Kubernetes',
                'dockerinventory'
            )];
        }
        if ($name === Install\Installer::CRON_AGENT) {
            return ['description' => __(
                'Lecture des conteneurs Docker déjà inventoriés par l’agent GLPI',
                'dockerinventory'
            )];
        }
        if ($name === Install\Installer::CRON_PROXMOX) {
            return ['description' => __('Lecture des conteneurs LXC de Proxmox VE', 'dockerinventory')];
        }
        if ($name === Install\Installer::CRON_FALCO) {
            return ['description' => __('Lecture des alertes d’exécution de Falco', 'dockerinventory')];
        }
        if ($name === Install\Installer::CRON_DOCKER) {
            return ['description' => __(
                'Import des stacks, services et conteneurs depuis les moteurs Docker joints directement',
                'dockerinventory'
            )];
        }
        if ($name === Install\Installer::CRON_WUD) {
            return ['description' => __("Lecture des versions des images depuis What's Up Docker", 'dockerinventory')];
        }

        return ['description' => __(
            'Import des stacks et services Docker (Swarm et Compose) depuis Portainer',
            'dockerinventory'
        )];
    }

    /**
     * Tâche automatique (toutes les heures) : registres des services qu'aucune connexion WUD ne
     * couvre (Docker Hub au plus une fois par jour et par image).
     */
    public static function cronRegistrycheck(CronTask $task): int
    {
        $report = (new RegistryImporter())->run();
        $task->addVolume($report['services']);
        $task->log(self::registryMessage($report));
        foreach ($report['errors'] as $error) {
            $task->log($error['endpoint'] . ' : ' . (self::errorLabels()[$error['code']] ?? $error['code']));
        }

        return $report['services'] > 0 ? 1 : 0;
    }

    /**
     * Tâche automatique (toutes les heures) : lecture de l'API de chaque connexion Harbor active.
     */
    public static function cronHarborimport(CronTask $task): int
    {
        global $DB;

        $done = 0;
        $where = ['is_active' => 1, 'type' => self::TYPE_HARBOR];
        foreach ($DB->request(['FROM' => static::getTable(), 'WHERE' => $where]) as $row) {
            $connection = new self();
            if (!$connection->getFromDB((int) $row['id'])) {
                continue;
            }
            $report = $connection->runHarborImport();
            $task->addVolume((int) $report['artifacts']);
            $task->log($connection->fields['name'] . ' : ' . self::harborMessage($report));
            foreach ($report['errors'] as $error) {
                $task->log($error['endpoint'] . ' : ' . (self::errorLabels()[$error['code']] ?? $error['code']));
            }
            $done++;
        }

        return $done > 0 ? 1 : 0;
    }

    /**
     * Tâche automatique (toutes les heures) : import de chaque connexion Kubernetes active.
     */
    public static function cronKubernetesimport(CronTask $task): int
    {
        global $DB;

        $done = 0;
        $where = ['is_active' => 1, 'type' => self::TYPE_KUBERNETES];
        foreach ($DB->request(['FROM' => static::getTable(), 'WHERE' => $where]) as $row) {
            $connection = new self();
            if (!$connection->getFromDB((int) $row['id'])) {
                continue;
            }
            $report = (new KubernetesImporter())->import($connection);
            $task->addVolume($report['services']);
            $task->log($connection->fields['name'] . ' : ' . self::kubernetesMessage($report));
            if ($report['status'] === self::STATUS_ERROR) {
                foreach ($report['errors'] as $error) {
                    $task->log(self::errorLabels()[$error['code']] ?? $error['code']);
                }
            } elseif ((int) ($connection->fields['k8s_trivy_operator'] ?? 0) === 1) {
                // Rapports de Trivy Operator (#89), si la connexion le demande : lecture seule.
                $trivy = (new TrivyOperatorReader())->read($connection);
                $task->log($connection->fields['name'] . ' : ' . self::trivyMessage($trivy));
            }
            $done++;
        }

        return $done > 0 ? 1 : 0;
    }

    /**
     * Tâche automatique (toutes les heures) : lecture de chaque source « Inventaire de l'agent GLPI »
     * active (#184), dans la base de GLPI seulement.
     */
    public static function cronAgentimport(CronTask $task): int
    {
        return self::cronImport($task, self::TYPE_AGENT);
    }

    /**
     * Tâche automatique (toutes les heures) : conteneurs LXC de chaque connexion Proxmox VE active (#82).
     */
    public static function cronProxmoximport(CronTask $task): int
    {
        return self::cronImport($task, self::TYPE_PROXMOX);
    }

    /**
     * Tâche automatique (toutes les heures) : alertes d'exécution de chaque connexion Falco active (#202).
     */
    public static function cronFalcoimport(CronTask $task): int
    {
        return self::cronImport($task, self::TYPE_FALCO);
    }

    /**
     * Tâche automatique (toutes les heures) : import de chaque connexion Docker Engine active (#79).
     */
    public static function cronDockerimport(CronTask $task): int
    {
        return self::cronImport($task, self::TYPE_DOCKER);
    }

    /**
     * Import de chaque connexion active d'un type, avec son message dans le journal de la tâche.
     */
    private static function cronImport(CronTask $task, string $type): int
    {
        global $DB;

        $done = 0;
        $where = ['is_active' => 1, 'type' => $type];
        foreach ($DB->request(['FROM' => static::getTable(), 'WHERE' => $where]) as $row) {
            $connection = new self();
            if (!$connection->getFromDB((int) $row['id'])) {
                continue;
            }
            $report = $connection->runImport();
            $task->addVolume((int) ($report['new'] ?? $report['services'] ?? 0));
            $task->log($connection->fields['name'] . ' : ' . $connection->importMessage($report));
            $done++;
        }

        return $done > 0 ? 1 : 0;
    }

    /**
     * Tâche automatique (toutes les heures) : lecture de chaque connexion WUD active.
     */
    public static function cronWudimport(CronTask $task): int
    {
        global $DB;

        $done = 0;
        $where = ['is_active' => 1, 'type' => self::TYPE_WUD];
        foreach ($DB->request(['FROM' => static::getTable(), 'WHERE' => $where]) as $row) {
            $connection = new self();
            if (!$connection->getFromDB((int) $row['id'])) {
                continue;
            }
            $report = (new WudImporter())->import($connection);
            $task->addVolume($report['containers']);
            $task->log(sprintf(
                __('%1$s : %2$s (%3$d conteneurs, %4$d services suivis, %5$d sans service)', 'dockerinventory'),
                $connection->fields['name'],
                self::statusLabel($report['status']),
                $report['containers'],
                $report['services'],
                $report['unmatched']
            ) . self::ticketsMessage($report['tickets']));
            $done++;
        }

        return $done > 0 ? 1 : 0;
    }

    /**
     * Tâche automatique (toutes les heures) : import de chaque connexion active.
     */
    public static function cronPortainerimport(CronTask $task): int
    {
        global $DB;

        $done = 0;
        $where = ['is_active' => 1, 'type' => self::TYPE_PORTAINER];
        foreach ($DB->request(['FROM' => static::getTable(), 'WHERE' => $where]) as $row) {
            $connection = new self();
            if (!$connection->getFromDB((int) $row['id'])) {
                continue;
            }
            $report = (new Importer())->import($connection);
            $task->addVolume($report['services']);
            $task->log(sprintf(
                __('%1$s : %2$s (%3$d services, %4$d retirés, %5$d nœuds ou hôtes)', 'dockerinventory'),
                $connection->fields['name'],
                self::statusLabel($report['status']),
                $report['services'],
                $report['retired'],
                $report['nodes']
            ) . self::warningsMessage($report) . self::envTicketsMessage($report));
            $done++;
        }

        return $done > 0 ? 1 : 0;
    }
}

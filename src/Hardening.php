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

use CommonGLPI;
use DbUtils;
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Hardening\EnvironmentSecrets;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\Ticket\EnvTickets;
use GlpiPlugin\Dockerinventory\Ticket\UpdateTickets;

/**
 * Configuration à risque des services (#71) : mode privilégié, root, socket Docker, réseau ou PID
 * de l'hôte, capacités ajoutées, absence de limites, système de fichiers en écriture, montages
 * sensibles de l'hôte, secrets en clair dans les variables (#200, option), relevés par l'import
 * (lecture seule). Onglet « Configuration à risque » des services et sous-page du même nom de
 * l'entrée Parc > Inventaire Docker.
 *
 * Le plugin constate ; la personne corrige sur la plateforme ou enregistre une exception justifiée
 * et datée (HardeningException). Rien n'est jamais modifié sur les plateformes.
 */
class Hardening extends CommonGLPI
{
    /** Filtre de la sous-page : services avec au moins une exception. */
    public const FILTER_EXCEPTION = 'exception';

    /** Filtre des services dont une exception expire bientôt (#99). */
    public const FILTER_EXPIRING = 'expiring';

    /** Préfixe des réglages de gravité des écarts de namespace (#199). */
    private const SEVERITY_SETTING = 'severity_';

    /** @var array<string, string>|null */
    private static ?array $overrides = null;

    /**
     * Gravités choisies pour les écarts de namespace (#199) ; absentes : gravité par défaut.
     *
     * @return array<string, string> Code => gravité.
     */
    public static function severityOverrides(): array
    {
        if (self::$overrides === null) {
            $keys = array_map(
                static fn (string $code): string => self::SEVERITY_SETTING . $code,
                HardeningMapper::NAMESPACE_RULES
            );
            $values = \Config::getConfigurationValues(Lifecycle\Settings::CONTEXT, $keys);
            self::$overrides = [];
            foreach (HardeningMapper::NAMESPACE_RULES as $code) {
                $value = (string) ($values[self::SEVERITY_SETTING . $code] ?? '');
                if (in_array($value, HardeningMapper::SEVERITIES, true)) {
                    self::$overrides[$code] = $value;
                }
            }
        }

        return self::$overrides;
    }

    /**
     * Enregistre les gravités choisies ; une valeur inconnue rend la gravité par défaut.
     *
     * @param array<mixed> $severities Code => gravité.
     */
    public static function saveSeverities(array $severities): void
    {
        $values = [];
        foreach (HardeningMapper::NAMESPACE_RULES as $code) {
            $value = $severities[$code] ?? '';
            $values[self::SEVERITY_SETTING . $code] = in_array($value, HardeningMapper::SEVERITIES, true)
                ? $value : HardeningMapper::RULES[$code];
        }
        \Config::setConfigurationValues(Lifecycle\Settings::CONTEXT, $values);
        self::$overrides = null;
    }

    /**
     * Désinstallation : gravités choisies retirées.
     */
    public static function uninstallSettings(): void
    {
        \Config::deleteConfigurationValues(Lifecycle\Settings::CONTEXT, array_map(
            static fn (string $code): string => self::SEVERITY_SETTING . $code,
            HardeningMapper::NAMESPACE_RULES
        ));
        self::$overrides = null;
    }

    public static function getTypeName($nb = 0)
    {
        return __('Configuration à risque', 'dockerinventory');
    }

    /**
     * @return string
     */
    public static function getIcon()
    {
        return 'ti ti-shield-exclamation';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_HARDENING;
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/hardening.form.php';
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!$item instanceof Service || $item->isNewItem() || !self::canView()) {
            return '';
        }
        $count = 0;
        if ($_SESSION['glpishow_count_on_tabs'] ?? false) {
            $count = self::describe($item->fields)['open'];
        }

        return self::createTabEntry(self::getTypeName(1), $count, static::class, self::getIcon());
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        // ajax/common.tabs.php sert le contenu sans passer par getTabNameForItem().
        if (!$item instanceof Service || !self::canView() || !$item->can($item->getID(), READ)) {
            return false;
        }
        // #200 : ticket « secret en clair » du service, et examen des variables activé ou non.
        $ticket = UpdateTickets::ticketFor((int) $item->getID(), EnvTickets::TABLE);
        if ($ticket !== null && !(new \Ticket())->can($ticket['id'], READ)) {
            $ticket = null;
        }
        $connection = new Connection();
        $known = $connection->getFromDB((int) $item->fields['plugin_dockerinventory_connections_id']);
        TemplateRenderer::getInstance()->display('@dockerinventory/hardening_tab.html.twig', [
            'service'  => self::describe($item->fields),
            'ticket'   => $ticket === null ? null : $ticket + ['url' => \Ticket::getFormURLWithID($ticket['id'])],
            'env_checked' => $known && $connection->checksEnvironment(),
        ] + self::viewContext());

        return true;
    }

    /**
     * Variables communes de l'onglet et de la sous-page.
     *
     * @return array<string, mixed>
     */
    public static function viewContext(): array
    {
        $today = substr((string) $_SESSION['glpi_currenttime'], 0, 10);

        return [
            'infos'       => self::infos(),
            'severities'  => self::severityInfos(),
            'secret_reasons' => self::secretReasonLabels(),
            'page_url'    => self::getPageURL(),
            'action_url'  => self::getFormURLForActions(),
            'can_create'  => HardeningException::canCreate(),
            'can_purge'   => HardeningException::canPurge(),
            'today'       => $today,
            'max_date'    => date('Y-m-d', (int) strtotime($today . ' +' . HardeningException::MAX_DAYS . ' days')),
            'default_end' => date('Y-m-d', (int) strtotime($today . ' +90 days')),
        ];
    }

    /**
     * Gravités : libellé, couleur, icône.
     *
     * @return array<string, array{label: string, color: string, icon: string, help: string}>
     */
    public static function severityInfos(): array
    {
        return [
            HardeningMapper::SEVERITY_CRITICAL => [
                'label' => __('Critique', 'dockerinventory'),
                'color' => 'danger',
                'icon'  => 'ti ti-alert-octagon',
                'help'  => __('Donne la main sur l’hôte : à corriger en priorité.', 'dockerinventory'),
            ],
            HardeningMapper::SEVERITY_HIGH => [
                'label' => __('Haute', 'dockerinventory'),
                'color' => 'orange',
                'icon'  => 'ti ti-alert-triangle',
                'help'  => __('Affaiblit fortement l’isolement du conteneur.', 'dockerinventory'),
            ],
            HardeningMapper::SEVERITY_MEDIUM => [
                'label' => __('Moyenne', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-alert-circle',
                'help'  => __('Aggrave les conséquences d’une compromission.', 'dockerinventory'),
            ],
            HardeningMapper::SEVERITY_LOW => [
                'label' => __('Basse', 'dockerinventory'),
                'color' => 'info',
                'icon'  => 'ti ti-info-circle',
                'help'  => __('Bonne pratique de durcissement non appliquée.', 'dockerinventory'),
            ],
        ];
    }

    /**
     * Écarts : libellé, explication et correction conseillée.
     *
     * @return array<string, array{label: string, help: string, fix: string, icon: string}>
     */
    public static function infos(): array
    {
        return [
            HardeningMapper::PRIVILEGED => [
                'label' => __('Mode privilégié', 'dockerinventory'),
                'icon'  => 'ti ti-crown',
                'help'  => __('Le conteneur a tous les droits sur l’hôte et ses périphériques.', 'dockerinventory'),
                'fix'   => __('Retirer « privileged » et n’ajouter que les capacités nécessaires.', 'dockerinventory'),
            ],
            HardeningMapper::DOCKER_SOCKET => [
                'label' => __('Socket du moteur de conteneurs monté', 'dockerinventory'),
                'icon'  => 'ti ti-plug-connected',
                'help'  => __(
                    'Qui accède à ce socket pilote le moteur, donc l’hôte entier.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Retirer le montage, ou passer par un proxy du socket en lecture seule limité aux appels utiles.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::HOST_NETWORK => [
                'label' => __('Réseau de l’hôte', 'dockerinventory'),
                'icon'  => 'ti ti-network',
                'help'  => __(
                    'Le conteneur partage les interfaces réseau de l’hôte : aucun isolement réseau.',
                    'dockerinventory'
                ),
                'fix'   => __('Utiliser un réseau dédié et publier seulement les ports utiles.', 'dockerinventory'),
            ],
            HardeningMapper::HOST_PID => [
                'label' => __('Processus de l’hôte visibles', 'dockerinventory'),
                'icon'  => 'ti ti-list-details',
                'help'  => __('Le conteneur voit et peut viser les processus de l’hôte.', 'dockerinventory'),
                'fix'   => __('Retirer le partage de l’espace des processus de l’hôte.', 'dockerinventory'),
            ],
            HardeningMapper::LXC_PRIVILEGED => [
                'label' => __('Conteneur LXC privilégié', 'dockerinventory'),
                'icon'  => 'ti ti-crown',
                'help'  => __(
                    'Le compte root du conteneur est celui de l’hôte : une évasion donne la main sur l’hôte.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Recréer le conteneur en mode non privilégié, à partir d’une sauvegarde.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::LXC_HOST_MOUNT => [
                'label' => __('Répertoire de l’hôte monté', 'dockerinventory'),
                'icon'  => 'ti ti-folder-share',
                'help'  => __(
                    'Le conteneur accède directement à un répertoire de l’hôte, non compris dans ses sauvegardes.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Utiliser un volume de stockage, ou limiter le montage au seul répertoire utile en lecture seule.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::LXC_NESTING => [
                'label' => __('Imbrication activée (nesting)', 'dockerinventory'),
                'icon'  => 'ti ti-box-multiple',
                'help'  => __(
                    'Le conteneur voit le contenu de /proc et /sys de l’hôte ; utile pour Docker ou systemd dans LXC.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'La garder seulement si le conteneur en a besoin, et jamais avec un conteneur privilégié.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::LXC_STOPPED_ONBOOT => [
                'label' => __('Arrêté, mais démarré avec l’hôte', 'dockerinventory'),
                'icon'  => 'ti ti-player-play',
                'help'  => __(
                    'Vu arrêté depuis longtemps : il repartirait, sans mises à jour, avec l’hôte.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Désactiver son démarrage automatique, ou le supprimer s’il ne sert plus.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::DANGEROUS_CAPABILITIES => [
                'label' => __('Capacités dangereuses ajoutées', 'dockerinventory'),
                'icon'  => 'ti ti-key',
                'help'  => __(
                    'Ces capacités permettent de sortir du conteneur ou d’agir sur l’hôte.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Retirer ces capacités ou les remplacer par une permission plus étroite.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::SENSITIVE_MOUNT => [
                'label' => __('Répertoire sensible de l’hôte monté', 'dockerinventory'),
                'icon'  => 'ti ti-folder-exclamation',
                'help'  => __(
                    'Le conteneur lit ou modifie des fichiers système de l’hôte.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Monter un volume ou un sous-répertoire dédié, en lecture seule si possible.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::PLAINTEXT_SECRET => [
                'label' => __('Secret en clair dans une variable d’environnement', 'dockerinventory'),
                'icon'  => 'ti ti-lock-open',
                'help'  => __(
                    'Qui lit la configuration du service lit ce secret. Sa valeur n’est jamais conservée ici.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Utiliser un secret Docker (variable _FILE) ou Kubernetes (secretKeyRef), puis changer le secret.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::HOST_IPC => [
                'label' => __('Mémoire partagée de l’hôte', 'dockerinventory'),
                'icon'  => 'ti ti-arrows-exchange',
                'help'  => __('Le conteneur partage les communications entre processus de l’hôte.', 'dockerinventory'),
                'fix'   => __('Retirer le partage de l’espace IPC de l’hôte.', 'dockerinventory'),
            ],
            HardeningMapper::ADDED_CAPABILITIES => [
                'label' => __('Capacités ajoutées', 'dockerinventory'),
                'icon'  => 'ti ti-key',
                'help'  => __('Droits du noyau en plus de ceux accordés par défaut.', 'dockerinventory'),
                'fix'   => __('Vérifier que chaque capacité est nécessaire.', 'dockerinventory'),
            ],
            HardeningMapper::ROOT_USER => [
                'label' => __('Exécution en root', 'dockerinventory'),
                'icon'  => 'ti ti-user-exclamation',
                'help'  => __(
                    'Aucun utilisateur non privilégié n’est défini : le processus tourne sans doute en root.',
                    'dockerinventory'
                ),
                'fix'   => __('Définir un utilisateur non privilégié (user, runAsNonRoot).', 'dockerinventory'),
            ],
            HardeningMapper::NO_NETWORK_POLICY => [
                'label' => __('Namespace sans politique réseau', 'dockerinventory'),
                'icon'  => 'ti ti-network-off',
                'help'  => __(
                    'Aucune NetworkPolicy dans le namespace : ses pods échangent librement, en entrée comme en sortie.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Créer une politique « refus par défaut », puis autoriser seulement les flux utiles.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::INGRESS_UNRESTRICTED => [
                'label' => __('Trafic entrant non restreint', 'dockerinventory'),
                'icon'  => 'ti ti-arrow-bar-to-right',
                'help'  => __(
                    'Aucune NetworkPolicy du namespace ne vise ces pods en entrée : tout peut les joindre.',
                    'dockerinventory'
                ),
                'fix'   => __('Ajouter une politique d’entrée qui vise ces pods.', 'dockerinventory'),
            ],
            HardeningMapper::EGRESS_UNRESTRICTED => [
                'label' => __('Trafic sortant non restreint', 'dockerinventory'),
                'icon'  => 'ti ti-arrow-bar-right',
                'help'  => __(
                    'Aucune NetworkPolicy du namespace ne vise ces pods en sortie : ils peuvent joindre tout.',
                    'dockerinventory'
                ),
                'fix'   => __('Ajouter une politique de sortie qui vise ces pods.', 'dockerinventory'),
            ],
            HardeningMapper::POD_SECURITY_OPEN => [
                'label' => __('Pod Security non imposé sur le namespace', 'dockerinventory'),
                'icon'  => 'ti ti-lock-off',
                'help'  => __(
                    'Aucun niveau baseline ou restricted imposé par étiquette : un réglage du cluster, non lu, peut '
                    . 's’appliquer.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Poser l’étiquette pod-security.kubernetes.io/enforce (baseline ou restricted) sur le namespace.',
                    'dockerinventory'
                ),
            ],
            HardeningMapper::NO_MEMORY_LIMIT => [
                'label' => __('Aucune limite de mémoire', 'dockerinventory'),
                'icon'  => 'ti ti-database',
                'help'  => __('Le conteneur peut épuiser la mémoire de l’hôte.', 'dockerinventory'),
                'fix'   => __('Fixer une limite de mémoire adaptée.', 'dockerinventory'),
            ],
            HardeningMapper::NO_CPU_LIMIT => [
                'label' => __('Aucune limite de processeur', 'dockerinventory'),
                'icon'  => 'ti ti-cpu',
                'help'  => __('Le conteneur peut accaparer le processeur de l’hôte.', 'dockerinventory'),
                'fix'   => __('Fixer une limite de processeur adaptée.', 'dockerinventory'),
            ],
            HardeningMapper::WRITABLE_ROOTFS => [
                'label' => __('Système de fichiers en écriture', 'dockerinventory'),
                'icon'  => 'ti ti-pencil',
                'help'  => __(
                    'Un attaquant peut modifier les fichiers de l’image dans le conteneur.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Passer le système de fichiers en lecture seule, avec des volumes pour les données.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * Raisons de signaler une variable d'environnement (#200).
     *
     * @return array<string, string>
     */
    public static function secretReasonLabels(): array
    {
        return [
            EnvironmentSecrets::REASON_NAME       => __('nom évocateur, valeur écrite en clair', 'dockerinventory'),
            EnvironmentSecrets::REASON_KEY        => __('format connu de clé ou de jeton', 'dockerinventory'),
            EnvironmentSecrets::REASON_CONNECTION => __(
                'mot de passe dans une adresse de connexion',
                'dockerinventory'
            ),
        ];
    }

    /**
     * Examen des variables d'environnement (#200) : connexions des entités actives qui le demandent,
     * parmi celles qui importent des services.
     *
     * @return array{active: int, total: int, config_url: string} `config_url` vide sans le droit de
     *     modifier la configuration.
     */
    public static function environmentChecks(): array
    {
        $table = Connection::getTable();
        $where = ['type' => Connection::WORKLOAD_TYPES, 'is_active' => 1]
            + (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true);

        return [
            'active'     => countElementsInTable($table, $where + ['check_env_variables' => 1]),
            'total'      => countElementsInTable($table, $where),
            'config_url' => Connection::canUpdate() ? ConfigPage::url() : '',
        ];
    }

    /**
     * Retire l'écart « secret en clair » des services d'une connexion qui n'examine pas (ou plus)
     * les variables d'environnement (#200) : un constat jamais mis à jour serait trompeur. Les
     * autres écarts et les exceptions restent.
     */
    public static function removeSecretFindings(int $connectionId): void
    {
        global $DB;

        $rows = $DB->request([
            'SELECT' => ['id', 'hardening'],
            'FROM'   => Service::getTable(),
            'WHERE'  => [
                'plugin_dockerinventory_connections_id' => $connectionId,
                'hardening' => ['LIKE', '%"' . HardeningMapper::PLAINTEXT_SECRET . '"%'],
            ],
        ]);
        foreach ($rows as $row) {
            $findings = HardeningMapper::withoutSecrets(HardeningMapper::decode((string) $row['hardening']) ?? []);
            $DB->update(
                Service::getTable(),
                ['hardening' => HardeningMapper::encode($findings)],
                ['id' => (int) $row['id']]
            );
        }
    }

    /**
     * Service, ses écarts et leurs exceptions.
     *
     * @param array<string, mixed> $row Ligne de la table des services.
     * @param array<string, array<string, mixed>>|null $exceptions Exceptions du service par écart
     *     (HardeningException::forServices()) ; null : lues ici.
     * @return array{id: int, name: string, url: string, stack_name: string, entities_id: int,
     *     is_retired: bool, analysed: bool, findings: list<array<string, mixed>>, open: int,
     *     worst: string, excepted: int, expired: int, expiring: int}
     *     Chaque écart porte `days_left` (jours restants de son exception en cours, sinon null) et
     *     `expiring` (exception en cours qui finit dans HardeningException::REMIND_DAYS jours au plus).
     */
    public static function describe(array $row, ?array $exceptions = null): array
    {
        $id = (int) ($row['id'] ?? 0);
        $findings = HardeningMapper::decode(isset($row['hardening']) ? (string) $row['hardening'] : null);
        $exceptions ??= HardeningException::forServices([$id])[$id] ?? [];
        $ends = array_map(static fn (array $e): string => (string) $e['date_end'], $exceptions);
        $rows = [];
        $open = [];
        $excepted = 0;
        $expired = 0;
        $expiring = 0;
        $today = (string) $_SESSION['glpi_currenttime'];
        foreach (HardeningMapper::evaluate($findings ?? [], $ends, $today, self::severityOverrides()) as $finding) {
            $daysLeft = null;
            $soon = false;
            if ($finding['exception'] === 'active') {
                $excepted++;
                $end = (string) $ends[$finding['code']];
                $daysLeft = HardeningException::daysLeft($end, $today);
                $soon = HardeningException::isExpiringSoon($end, $today);
                $expiring += $soon ? 1 : 0;
            } else {
                $open[] = $finding['code'];
                $expired += $finding['exception'] === 'expired' ? 1 : 0;
            }
            $rows[] = $finding + [
                'exception_row' => $exceptions[$finding['code']] ?? null,
                'days_left'     => $daysLeft,
                'expiring'      => $soon,
            ];
        }

        return [
            'id'          => $id,
            'name'        => (string) ($row['name'] ?? ''),
            'url'         => Service::getFormURLWithID($id),
            'stack_name'  => (string) ($row['stack_name'] ?? ''),
            'entities_id' => (int) ($row['entities_id'] ?? 0),
            'is_retired'  => (bool) ($row['is_retired'] ?? false),
            'analysed'    => $findings !== null,
            'findings'    => $rows,
            'open'        => count($open),
            'worst'       => HardeningMapper::worst($open, self::severityOverrides()),
            'excepted'    => $excepted,
            'expired'     => $expired,
            'expiring'    => $expiring,
        ];
    }

    /**
     * Services actifs analysés, visibles dans les entités actives, avec leurs écarts.
     *
     * @return array{services: list<array<string, mixed>>, counts: array{analysed: int, compliant: int,
     *     not_analysed: int, with_exception: int, expiring: int, critical: int, high: int, medium: int,
     *     low: int},
     *     rate: int|null, rate_serious: int|null}
     *     `rate` : part des services analysés sans écart ouvert (pour cent), null si aucun ;
     *     `rate_serious` : part sans écart ouvert critique ni haut.
     */
    public static function overview(string $filter = ''): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request([
                'FROM'  => Service::getTable(),
                'WHERE' => ['is_retired' => 0]
                    + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true),
                'ORDER' => ['stack_name', 'name'],
            ]) as $row
        ) {
            $rows[] = $row;
        }
        $exceptions = HardeningException::forServices(array_map(static fn (array $r): int => (int) $r['id'], $rows));

        $counts = [
            'analysed' => 0, 'compliant' => 0, 'not_analysed' => 0, 'with_exception' => 0, 'expiring' => 0,
            HardeningMapper::SEVERITY_CRITICAL => 0, HardeningMapper::SEVERITY_HIGH => 0,
            HardeningMapper::SEVERITY_MEDIUM => 0, HardeningMapper::SEVERITY_LOW => 0,
        ];
        $services = [];
        foreach ($rows as $row) {
            $service = self::describe($row, $exceptions[(int) $row['id']] ?? []);
            if (!$service['analysed']) {
                $counts['not_analysed']++;
                continue;
            }
            $counts['analysed']++;
            if ($service['open'] === 0) {
                $counts['compliant']++;
            } else {
                $counts[$service['worst']]++;
            }
            $hasException = $service['excepted'] + $service['expired'] > 0;
            $counts['with_exception'] += $hasException ? 1 : 0;
            $counts['expiring'] += $service['expiring'];
            if ($service['findings'] === []) {
                continue;
            }
            if (
                ($filter === self::FILTER_EXCEPTION && !$hasException)
                || ($filter === self::FILTER_EXPIRING && $service['expiring'] === 0)
                || (in_array($filter, HardeningMapper::SEVERITIES, true) && $service['worst'] !== $filter)
            ) {
                continue;
            }
            $services[] = $service;
        }
        // Les plus graves d'abord, puis le plus d'écarts ouverts.
        $rank = array_flip(array_merge(HardeningMapper::SEVERITIES, ['']));
        usort(
            $services,
            static fn (array $a, array $b): int
                => [$rank[$a['worst']], -$a['open']] <=> [$rank[$b['worst']], -$b['open']]
        );

        $serious = $counts[HardeningMapper::SEVERITY_CRITICAL] + $counts[HardeningMapper::SEVERITY_HIGH];

        return [
            'services'     => $services,
            'counts'       => $counts,
            'rate'         => self::rate($counts['compliant'], $counts['analysed']),
            'rate_serious' => self::rate($counts['analysed'] - $serious, $counts['analysed']),
        ];
    }

    /**
     * Pourcentage arrondi à l'inférieur (100 seulement si tout est conforme), null sans total.
     */
    public static function rate(int $part, int $total): ?int
    {
        return $total > 0 ? (int) floor(100 * $part / $total) : null;
    }
}

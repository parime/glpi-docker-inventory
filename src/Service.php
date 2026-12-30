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

use Appliance;
use CommonGLPI;
use DbUtils;
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Agent\AgentMapper;
use GlpiPlugin\Dockerinventory\Compat\Base\ServiceBase;
use GlpiPlugin\Dockerinventory\Drift\DriftComparator;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesMapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxInventory;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxMapper;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;
use GlpiPlugin\Dockerinventory\Ticket\EnvTickets;
use Profile_User;
use Session;

/**
 * Service Docker importé depuis Portainer : service Swarm, service Compose d'un hôte autonome ou
 * conteneur autonome hors Compose ; ou conteneur d'une charge de travail Kubernetes (Deployment,
 * StatefulSet, DaemonSet, CronJob). Lecture seule : seul l'import écrit ces fiches,
 * et ne les supprime jamais (un service disparu est marqué « retiré »).
 */
class Service extends ServiceBase
{
    public const RIGHTNAME = 'plugin_dockerinventory_service';

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Services de conteneurs', 'dockerinventory')
            : __('Service de conteneur', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-brand-docker';
    }

    public static function canView(): bool
    {
        return (bool) Session::haveRight(self::RIGHTNAME, READ);
    }

    /**
     * Le compte peut-il lire les services de cette entité ? Il lui faut, sur un profil valable dans
     * l'entité, le droit de lecture des services du plugin (destinataires des notifications). Une
     * adresse sans compte ne peut rien lire.
     */
    public static function isReadableBy(int $usersId, int $entity): bool
    {
        if ($usersId <= 0) {
            return false;
        }
        $profiles = array_map('intval', array_keys(Profile_User::getUserProfiles(
            $usersId,
            getEntitiesRestrictCriteria('glpi_profiles_users', '', max(0, $entity), true)
        )));
        if ($profiles === []) {
            return false;
        }

        return countElementsInTable('glpi_profilerights', [
            'profiles_id' => $profiles,
            'name'        => self::RIGHTNAME,
            'rights'      => ['&', READ],
        ]) > 0;
    }

    public static function canCreate(): bool
    {
        return false;
    }

    public static function canUpdate(): bool
    {
        return false;
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return false;
    }

    /**
     * @return array<int, string>
     */
    public function getRights($interface = 'central')
    {
        return [READ => __('Read')];
    }

    public function defineTabs($options = [])
    {
        $tabs = [];
        $this->addDefaultFormTab($tabs);
        $this->addStandardTab(ImageVersion::class, $tabs, $options);
        $this->addStandardTab(Exposure::class, $tabs, $options);
        $this->addStandardTab(Hardening::class, $tabs, $options);
        $this->addStandardTab(RuntimeAlert::class, $tabs, $options);
        $this->addStandardTab(VolumeBackup::class, $tabs, $options);

        return $tabs;
    }

    public function rawSearchOptions()
    {
        $table = static::getTable();
        $own = [
            2  => ['id', __('ID'), 'number'],
            3  => ['image', __('Image', 'dockerinventory'), 'string'],
            4  => ['tag', __('Tag', 'dockerinventory'), 'string'],
            5  => ['digest', __('Empreinte (digest)', 'dockerinventory'), 'string'],
            6  => ['replicas', __('Réplicas voulus', 'dockerinventory'), 'number'],
            7  => ['running_replicas', __('Réplicas en cours', 'dockerinventory'), 'number'],
            9  => ['stack_name', __('Stack', 'dockerinventory'), 'string'],
            10 => ['is_retired', __('Retiré', 'dockerinventory'), 'bool'],
            11 => ['last_seen', __('Vu la dernière fois', 'dockerinventory'), 'datetime'],
            12 => ['endpoint_name', __('Environnement Portainer', 'dockerinventory'), 'string'],
            14 => ['ports', __('Ports publiés', 'dockerinventory'), 'text'],
            15 => ['networks', __('Réseaux', 'dockerinventory'), 'text'],
            16 => ['secrets', __('Secrets (noms)', 'dockerinventory'), 'text'],
            17 => ['date_retired', __('Retiré le', 'dockerinventory'), 'datetime'],
            18 => ['kind', __('Nature', 'dockerinventory'), 'specific'],
            19 => ['state', __('État des conteneurs', 'dockerinventory'), 'string'],
            20 => ['restart_policy', __('Politique de redémarrage', 'dockerinventory'), 'string'],
            21 => ['volumes', __('Volumes (noms)', 'dockerinventory'), 'text'],
            // #78 : volumes sans sauvegarde déclarée (VolumeBackup::refreshService()).
            VolumeBackup::SEARCH_OPTION => [
                'volumes_unbacked',
                __('Volumes sans sauvegarde déclarée', 'dockerinventory'),
                'number',
            ],
            // #87 : dérive entre la stack déclarée et ce qui tourne (ServiceDrift).
            ServiceDrift::SEARCH_OPTION => ['drift_status', __('Dérive', 'dockerinventory'), 'specific'],
            // #93 : réservations comparées à la consommation, limites fixées (ServiceSizing).
            ServiceSizing::SEARCH_OPTION => ['sizing_status', __('Dimensionnement', 'dockerinventory'), 'specific'],
            ServiceSizing::SEARCH_OPTION_LIMITS => [
                'limits_status',
                __('Limites de ressources', 'dockerinventory'),
                'specific',
            ],
            // #82 : conteneurs LXC de Proxmox VE.
            25 => ['os_name', __('Système du conteneur', 'dockerinventory'), 'string'],
            26 => ['os_version', __('Version du système', 'dockerinventory'), 'string'],
            ProxmoxInventory::SEARCH_OPTION_COMPUTER => [
                'computers_id',
                __('Conteneur dans GLPI', 'dockerinventory'),
                'specific',
            ],
        ];
        $options = parent::rawSearchOptions();
        foreach ($own as $id => [$field, $name, $datatype]) {
            $options[] = [
                'id'            => $id,
                'table'         => $table,
                'field'         => $field,
                'name'          => $name,
                'datatype'      => $datatype,
                'massiveaction' => false,
            ] + ($datatype === 'specific' ? ['searchtype' => ['equals', 'notequals']] : [])
                + ($field === 'computers_id' ? ['additionalfields' => ['kind']] : []);
        }
        $options[] = [
            'id'            => 8,
            'table'         => Appliance::getTable(),
            'field'         => 'name',
            'linkfield'     => 'appliances_id',
            'name'          => Appliance::getTypeName(1),
            'datatype'      => 'dropdown',
            'massiveaction' => false,
        ];
        $options[] = [
            'id'            => 13,
            'table'         => Connection::getTable(),
            'field'         => 'name',
            'linkfield'     => 'plugin_dockerinventory_connections_id',
            'name'          => Connection::getTypeName(1),
            'datatype'      => 'itemlink',
            'massiveaction' => false,
        ];
        // #83 : calculé à l'affichage pour la personne connectée, donc ni filtre ni tri en base ; le
        // résumé au-dessus de la liste donne les services les moins bien notés.
        $options[] = [
            'id'            => ServiceScore::SEARCH_OPTION,
            'table'         => $table,
            'field'         => 'id',
            'name'          => ServiceScore::getTypeName(),
            'datatype'      => 'specific',
            'massiveaction' => false,
            'nosearch'      => true,
            'nosort'        => true,
        ];
        $options[] = [
            'id'            => 80,
            'table'         => 'glpi_entities',
            'field'         => 'completename',
            'name'          => \Entity::getTypeName(1),
            'datatype'      => 'dropdown',
            'massiveaction' => false,
        ];

        return $options;
    }

    /**
     * Libellés des natures de service (colonne `kind`).
     *
     * @return array<string, string>
     */
    public static function kindLabels(): array
    {
        return [
            PortainerMapper::KIND_SWARM     => __('Service Swarm', 'dockerinventory'),
            PortainerMapper::KIND_COMPOSE   => __('Service Compose', 'dockerinventory'),
            PortainerMapper::KIND_CONTAINER => __('Conteneur autonome', 'dockerinventory'),
            ProxmoxMapper::KIND             => __('Conteneur LXC', 'dockerinventory'),
            KubernetesMapper::KIND_DEPLOYMENT  => 'Deployment',
            KubernetesMapper::KIND_STATEFULSET => 'StatefulSet',
            KubernetesMapper::KIND_DAEMONSET   => 'DaemonSet',
            KubernetesMapper::KIND_CRONJOB     => 'CronJob',
        ];
    }

    /**
     * Conteneur LXC absent ou présent parmi les ordinateurs de GLPI (#82).
     *
     * @return array{string, string}
     */
    private static function computerLinkLabels(): array
    {
        return [__('Absent de GLPI', 'dockerinventory'), __('Rattaché à un ordinateur', 'dockerinventory')];
    }

    /**
     * Libellés des états d'une charge Kubernetes (colonne `state`).
     *
     * @return array<string, string>
     */
    public static function kubernetesStateLabels(): array
    {
        return [
            KubernetesMapper::STATE_AVAILABLE   => __('Disponible', 'dockerinventory'),
            KubernetesMapper::STATE_PROGRESSING => __('Mise à jour en cours', 'dockerinventory'),
            KubernetesMapper::STATE_DEGRADED    => __('Dégradé', 'dockerinventory'),
            KubernetesMapper::STATE_UNAVAILABLE => __('Indisponible', 'dockerinventory'),
            KubernetesMapper::STATE_SCALED_DOWN => __('Arrêté (0 réplica)', 'dockerinventory'),
            KubernetesMapper::STATE_SUSPENDED   => __('Suspendu', 'dockerinventory'),
            KubernetesMapper::STATE_ACTIVE      => __('Tâche en cours', 'dockerinventory'),
            KubernetesMapper::STATE_SCHEDULED   => __('Planifié', 'dockerinventory'),
        ];
    }

    /**
     * @param array<string, mixed>|string $values
     * @param array<string, mixed> $options
     */
    public static function getSpecificValueToDisplay($field, $values, array $options = [])
    {
        if ($field === 'kind') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;

            return htmlescape(self::kindLabels()[$value] ?? $value);
        }
        if ($field === 'computers_id') {
            // Rattaché ou non, sans nommer l'ordinateur (droits contrôlés sur la fiche du service).
            $isLxc = is_array($values) && ($values['kind'] ?? '') === ProxmoxMapper::KIND;
            $linked = is_array($values) && (int) ($values[$field] ?? 0) > 0;

            return $isLxc ? htmlescape(self::computerLinkLabels()[$linked ? 1 : 0]) : '-';
        }
        if ($field === 'drift_status') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;
            $infos = ServiceDrift::statusInfos();

            return TemplateRenderer::getInstance()->render('@dockerinventory/_drift_badge.html.twig', [
                'info' => $infos[$value] ?? $infos[DriftComparator::STATUS_UNVERIFIED],
            ]);
        }
        if ($field === 'sizing_status') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;
            $infos = ServiceSizing::statusInfos();

            return TemplateRenderer::getInstance()->render('@dockerinventory/_sizing_badge.html.twig', [
                'info' => $infos[$value] ?? $infos[''],
            ]);
        }
        if ($field === 'limits_status') {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;

            return htmlescape(ServiceSizing::limitLabels()[$value] ?? $value);
        }
        if ($field === 'id' && ($options['searchopt']['datatype'] ?? '') === 'specific') {
            $result = ServiceScore::all()[(int) (is_array($values) ? ($values[$field] ?? 0) : $values)] ?? null;

            // Service retiré : pas de score.
            return $result === null ? '-' : TemplateRenderer::getInstance()->render(
                '@dockerinventory/_score_badge.html.twig',
                ['score' => ServiceScore::present($result), 'show_losses' => true]
            );
        }

        return parent::getSpecificValueToDisplay($field, $values, $options);
    }

    /**
     * @param array<string, mixed>|string $values
     * @param array<string, mixed> $options
     */
    public static function getSpecificValueToSelect($field, $name = '', $values = '', array $options = [])
    {
        if ($field === 'computers_id') {
            return \Dropdown::showFromArray(
                (string) $name,
                [0 => self::computerLinkLabels()[0]],
                ['display' => false, 'value' => 0] + $options
            );
        }
        $choices = match ($field) {
            'kind'          => self::kindLabels(),
            'drift_status'  => array_column(ServiceDrift::statusInfos(), 'label', 'code'),
            'sizing_status' => array_column(ServiceSizing::statusInfos(), 'label', 'code'),
            'limits_status' => ServiceSizing::limitLabels(),
            default         => null,
        };
        if ($choices !== null) {
            $value = is_array($values) ? (string) ($values[$field] ?? '') : (string) $values;

            return \Dropdown::showFromArray(
                (string) $name,
                $choices,
                ['display' => false, 'value' => $value] + $options
            );
        }

        return parent::getSpecificValueToSelect($field, $name, $values, $options);
    }

    /**
     * Exceptions aux écarts de configuration (#71) et sauvegardes déclarées des volumes (#78) du
     * service : sans objet sans lui.
     */
    public function cleanDBonPurge()
    {
        global $DB;

        (new HardeningException())->deleteByCriteria(['plugin_dockerinventory_services_id' => $this->getID()], true);
        (new VolumeBackup())->deleteByCriteria(['plugin_dockerinventory_services_id' => $this->getID()], true);
        // Suivi du ticket « secret en clair » (#200) ; le ticket lui-même reste.
        $DB->delete(EnvTickets::TABLE, ['plugin_dockerinventory_services_id' => $this->getID()]);
        // Alertes d'exécution (#202) : gardées, sans service.
        $DB->update(
            RuntimeAlert::getTable(),
            ['plugin_dockerinventory_services_id' => 0, 'link_method' => ''],
            ['plugin_dockerinventory_services_id' => $this->getID()]
        );
        // Consommation mesurée (#93).
        UsageStore::forget(['plugin_dockerinventory_services_id' => (int) $this->getID()]);
    }

    public function showForm($ID, array $options = [])
    {
        $this->initForm($ID, $options);
        // #83 : score de santé et ce qui fait perdre des points ; aucun pour un service retiré.
        // Ni pour un conteneur LXC (#82) : les critères portent sur une image.
        $score = $this->fields['kind'] === ProxmoxMapper::KIND
            ? null
            : (ServiceScore::forServices([(int) $ID => $this->fields])[(int) $ID] ?? null);
        $image = [
            'image'       => (string) $this->fields['image'],
            'tag'         => (string) $this->fields['tag'],
            'digest'      => (string) $this->fields['digest'],
            'entities_id' => (int) $this->fields['entities_id'],
        ];
        TemplateRenderer::getInstance()->display('@dockerinventory/service_form.html.twig', [
            'item'      => $this,
            'params'    => ['canedit' => false] + $options,
            'service'   => self::present($this->fields),
            // #82 : conteneur LXC, son système et son ordinateur.
            'lxc'       => ProxmoxInventory::present($this->fields),
            'appliance' => self::applianceLink((int) $this->fields['appliances_id']),
            'nodes'     => $this->getNodes(),
            // #76 : registre, tag mobile et signature de l'image.
            'provenance' => $image['image'] !== '' ? ImageProvenance::present(
                $image,
                HarborArtifact::linkService($image),
                HarborArtifact::managedHosts()
            ) : null,
            'score'     => $score !== null ? ServiceScore::present($score) : null,
            // #85 : badge « combinaison à risque » sur la fiche, détail dans l'onglet Exposition.
            'combinations' => RiskCombination::forServices([(int) $ID => $this->fields])[(int) $ID] ?? [],
            // #87 : écart avec le fichier de la stack, et même application dans les autres environnements.
            'environments' => ServiceDrift::environments((int) $ID)['groups'],
            // #93 : réservations et limites comparées à la consommation.
            'sizing'    => ServiceSizing::present($this->fields),
            'combinations_url' => Exposure::getPageURL() . '&filter=' . Exposure::FILTER_COMBINATION,
        ]);

        return true;
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!$item instanceof Appliance || $item->isNewItem() || !self::canView()) {
            return '';
        }
        $count = 0;
        if ($_SESSION['glpishow_count_on_tabs'] ?? false) {
            $count = countElementsInTable(static::getTable(), self::criteriaForAppliance((int) $item->getID()));
        }

        return self::createTabEntry(__('Services', 'dockerinventory'), $count, static::class, self::getIcon());
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        // ajax/common.tabs.php sert le contenu sans passer par getTabNameForItem().
        if (!$item instanceof Appliance || !self::canView() || !$item->can($item->getID(), READ)) {
            return false;
        }
        global $DB;

        $rows = [];
        $iterator = $DB->request([
            'FROM'  => static::getTable(),
            'WHERE' => self::criteriaForAppliance((int) $item->getID()),
            'ORDER' => ['is_retired', 'name'],
        ]);
        foreach ($iterator as $row) {
            $rows[(int) $row['id']] = $row;
        }
        // #83 : note de l'application et de chacun de ses services actifs.
        $scores = ServiceScore::forAppliance($rows);
        $services = [];
        foreach ($rows as $id => $row) {
            $services[] = self::present($row) + ['score' => $scores['services'][$id] ?? null];
        }
        TemplateRenderer::getInstance()->display('@dockerinventory/appliance_services.html.twig', [
            'services' => $services,
            'score'    => $scores['appliance'],
        ]);

        return true;
    }

    /**
     * @return array<int|string, mixed>
     */
    private static function criteriaForAppliance(int $applianceId): array
    {
        return ['appliances_id' => $applianceId]
            + (new DbUtils())->getEntitiesRestrictCriteria(static::getTable(), '', '', true);
    }

    /**
     * Valeurs prêtes à afficher (échappées par Twig).
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public static function present(array $row): array
    {
        $digest = (string) ($row['digest'] ?? '');
        $replicas = $row['replicas'] ?? null;
        $running = (int) ($row['running_replicas'] ?? 0);
        $kind = (string) ($row['kind'] ?? '') ?: PortainerMapper::KIND_SWARM;
        $states = self::split((string) ($row['state'] ?? ''));
        $isKubernetes = in_array($kind, KubernetesMapper::workloadKinds(), true);
        $isCronJob = $kind === KubernetesMapper::KIND_CRONJOB;
        $replicasText = match (true) {
            $isCronJob        => sprintf(__('%d tâche(s) active(s)', 'dockerinventory'), $running),
            $replicas === null => sprintf(__('%d (global)', 'dockerinventory'), $running),
            default           => sprintf('%d / %d', $running, (int) $replicas),
        };

        return [
            'id'           => (int) ($row['id'] ?? 0),
            'url'          => self::getFormURLWithID((int) ($row['id'] ?? 0)),
            'name'         => (string) ($row['name'] ?? ''),
            'stack_name'   => (string) ($row['stack_name'] ?? ''),
            'image'        => (string) ($row['image'] ?? ''),
            'tag'          => (string) ($row['tag'] ?? ''),
            'digest'       => $digest,
            'digest_short' => strlen($digest) > 19 ? substr($digest, 0, 19) . '...' : $digest,
            'mode'         => (string) ($row['mode'] ?? ''),
            'replicas'     => $replicasText,
            // Conteneur LXC arrêté : un état normal, pas une panne.
            'replicas_ok'  => $isCronJob || $kind === ProxmoxMapper::KIND
                || ($replicas === null ? $running > 0 : $running >= (int) $replicas),
            'ports'        => self::split((string) ($row['ports'] ?? '')),
            'networks'     => self::split((string) ($row['networks'] ?? '')),
            'secrets'      => self::split((string) ($row['secrets'] ?? '')),
            'volumes'      => array_map(
                static fn (string $volume): string => PortainerMapper::isAnonymousVolume($volume)
                    ? sprintf(__('volume anonyme %s', 'dockerinventory'), substr($volume, 0, 12))
                    : $volume,
                self::split((string) ($row['volumes'] ?? ''))
            ),
            'kind'         => $kind,
            'kind_label'   => self::kindLabels()[$kind] ?? $kind,
            'is_swarm'     => $kind === PortainerMapper::KIND_SWARM,
            'is_kubernetes' => $isKubernetes,
            // Source « Inventaire de l'agent GLPI » (#184) : hôte = ordinateur, image non transmise.
            'is_agent'     => str_starts_with((string) ($row['service_uid'] ?? ''), AgentMapper::UID_PREFIX . ':'),
            'is_lxc'       => $kind === ProxmoxMapper::KIND,
            'os'           => trim(($row['os_name'] ?? '') . ' ' . ($row['os_version'] ?? '')),
            'is_cronjob'   => $isCronJob,
            'stack_label'  => $isKubernetes ? __('Namespace', 'dockerinventory') : __('Stack', 'dockerinventory'),
            'state_labels' => $isKubernetes ? array_map(
                static fn (string $state): string => self::kubernetesStateLabels()[$state] ?? $state,
                $states
            ) : [],
            'states'       => $states,
            'restart_policy' => (string) ($row['restart_policy'] ?? ''),
            'endpoint'     => (string) ($row['endpoint_name'] ?? ''),
            'is_retired'   => (bool) ($row['is_retired'] ?? false),
            'date_retired' => (string) ($row['date_retired'] ?? ''),
            'last_seen'    => (string) ($row['last_seen'] ?? ''),
            'drift'        => ServiceDrift::present($row),
        ];
    }

    /**
     * @return list<string>
     */
    private static function split(string $value): array
    {
        return $value === '' ? [] : explode(', ', $value);
    }

    /**
     * @return array{name: string, url: string}|null Null si absente ou non visible.
     */
    private static function applianceLink(int $applianceId): ?array
    {
        $appliance = new Appliance();
        if ($applianceId <= 0 || !$appliance->can($applianceId, READ)) {
            return null;
        }

        return ['name' => (string) $appliance->fields['name'], 'url' => Appliance::getFormURLWithID($applianceId)];
    }

    /**
     * Nœuds où tournent les tâches du service, avec l'ordinateur rattaché quand il est visible.
     *
     * @return list<array<string, mixed>>
     */
    private function getNodes(): array
    {
        global $DB;

        $nodes = [];
        $iterator = $DB->request([
            'SELECT'     => ['n.*', 'sn.running_tasks'],
            'FROM'       => 'glpi_plugin_dockerinventory_services_nodes AS sn',
            'INNER JOIN' => [
                Node::getTable() . ' AS n' => ['ON' => ['sn' => 'plugin_dockerinventory_nodes_id', 'n' => 'id']],
            ],
            'WHERE'      => ['sn.plugin_dockerinventory_services_id' => (int) $this->getID()],
            'ORDER'      => 'n.hostname',
        ]);
        foreach ($iterator as $row) {
            $nodes[] = Node::present($row);
        }

        return $nodes;
    }
}

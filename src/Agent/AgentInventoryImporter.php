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

namespace GlpiPlugin\Dockerinventory\Agent;

use Computer;
use Config;
use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Source « Inventaire de l'agent GLPI » (#184) : conteneurs Docker que l'agent GLPI a déjà remontés
 * et que le cœur de GLPI range comme machines virtuelles de type « docker » des ordinateurs
 * (`glpi_itemvirtualmachines`, mêmes table et colonnes sous GLPI 11 et 12). Aucun appel extérieur,
 * aucun compte : la lecture se fait dans la base de GLPI, rien n'est écrit dans l'inventaire du cœur.
 *
 * - ordinateur qui porte au moins un conteneur, dans l'entité de la connexion et ses sous-entités
 *   => hôte Docker autonome rattaché à cet ordinateur ;
 * - conteneur => fiche de service (conteneur autonome), repérée par l'hôte et le nom : un conteneur
 *   recréé sous le même nom reste le même élément ;
 * - conteneur déjà connu d'une autre source (Portainer...) sur le même ordinateur : pas de doublon ;
 * - conteneur absent : le cœur ne retire un conteneur qu'après un inventaire complet de son hôte ;
 *   il est alors marqué « retiré », jamais supprimé ;
 * - option « Importer les machines virtuelles » de l'inventaire désactivée : rien n'est retiré ;
 * - contrôle, sans rien modifier : ordinateurs créés pour des conteneurs (option « Créer un
 *   ordinateur pour les machines virtuelles »).
 *
 * @phpstan-import-type AgentContainer from AgentMapper
 * @phpstan-type AgentReport array{status: int, hosts: int, services: int, running: int, retired: int,
 *     duplicates: int, vm_computers: int, import_vm: bool, vm_as_computer: bool,
 *     errors: list<array{endpoint: string, code: string}>, warnings: list<array{endpoint: string, code: string}>}
 */
final class AgentInventoryImporter
{
    /** L'option « Importer les machines virtuelles » de l'inventaire de GLPI est désactivée. */
    public const WARNING_IMPORT_VM_OFF = 'agent_import_vm_off';

    /** Des ordinateurs ont été créés pour des conteneurs (« Créer un ordinateur pour les machines virtuelles »). */
    public const WARNING_VM_COMPUTERS = 'agent_vm_computers';

    /** Ordinateurs affichés au plus dans le contrôle. */
    public const COMPUTERS_MAX = 50;

    /**
     * @return AgentReport
     */
    public function import(Connection $connection): array
    {
        $store = new InventoryStore((string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')));
        $settings = self::inventorySettings();
        $connectionId = (int) $connection->getID();
        $report = [
            'status'         => Connection::STATUS_OK,
            'hosts'          => 0,
            'services'       => 0,
            'running'        => 0,
            'retired'        => 0,
            'duplicates'     => 0,
            'vm_computers'   => 0,
            'import_vm'      => $settings['import_vm'],
            'vm_as_computer' => $settings['vm_as_computer'],
            'errors'         => [],
            'warnings'       => [],
        ];

        $containers = self::containers(self::entities($connection));
        $known = $this->knownElsewhere($connectionId, array_keys($containers));
        $nodeRows = [];
        $seenServices = [];
        foreach ($containers as $computerId => $list) {
            $hostKnown = $known[$computerId] ?? ['uids' => [], 'names' => [], 'swarm' => []];
            foreach ($list as $container) {
                if (AgentMapper::isKnown($container['uuid'], $container['name'], $hostKnown)) {
                    $report['duplicates']++;
                    continue;
                }
                if (!isset($nodeRows[$computerId])) {
                    $nodeRows[$computerId] = $store->upsertNode(
                        $connection,
                        $computerId,
                        AgentMapper::node($computerId, $container['computer_name']),
                        $computerId
                    );
                    $report['hosts']++;
                }
                $service = AgentMapper::service($container);
                $serviceId = $store->upsertService(
                    $connection,
                    $computerId,
                    $container['computer_name'],
                    $service,
                    ['id' => 0, 'appliances_id' => 0]
                );
                // Hôte du conteneur sur la fiche du service (conteneurs en cours : 0 ou 1).
                $nodeUid = AgentMapper::nodeUid($computerId);
                $store->replacePlacement(
                    $serviceId,
                    [$nodeUid => (int) $service['running_replicas']],
                    [$nodeUid => $nodeRows[$computerId]]
                );
                $seenServices[] = $serviceId;
                $report['services']++;
                $report['running'] += (int) $service['running_replicas'];
            }
        }

        if (!$settings['import_vm']) {
            // Le cœur ne met plus à jour les machines virtuelles : rien n'est retiré.
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_IMPORT_VM_OFF];
        } else {
            $report['retired'] = $store->retire(Service::getTable(), $connectionId, [], $seenServices);
            $store->retire(Node::getTable(), $connectionId, [], array_values($nodeRows));
        }

        $report['vm_computers'] = count(self::containerComputers($connection, self::COMPUTERS_MAX + 1, false));
        if ($report['vm_computers'] > 0) {
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_VM_COMPUTERS];
        }
        if ($report['warnings'] !== []) {
            $report['status'] = Connection::STATUS_WARNING;
        }
        $store->saveReport($connection, $report, $report['status']);

        return $report;
    }

    /**
     * Réglages de l'inventaire natif de GLPI utiles à cette source (Administration > Inventaire).
     *
     * @return array{import_vm: bool, vm_as_computer: bool}
     */
    public static function inventorySettings(): array
    {
        $config = Config::getConfigurationValues('inventory', ['import_vm', 'vm_as_computer']);

        return [
            // Valeur par défaut de GLPI : machines virtuelles importées.
            'import_vm'      => (int) ($config['import_vm'] ?? 1) === 1,
            'vm_as_computer' => (int) ($config['vm_as_computer'] ?? 0) === 1,
        ];
    }

    /**
     * Entité de la connexion et ses sous-entités.
     *
     * @return list<int>
     */
    public static function entities(Connection $connection): array
    {
        return array_values(array_map(
            'intval',
            (new DbUtils())->getSonsOf('glpi_entities', (int) $connection->fields['entities_id'])
        ));
    }

    /**
     * Conteneurs Docker des ordinateurs des entités données, rangés par ordinateur.
     *
     * @param list<int> $entities
     * @return array<int, list<AgentContainer>>
     */
    public static function containers(array $entities): array
    {
        global $DB;

        if ($entities === []) {
            return [];
        }
        $iterator = $DB->request([
            'SELECT'     => [
                'v.name', 'v.uuid', 'v.items_id', 'c.name AS computer_name', 's.name AS state_name',
            ],
            'FROM'       => 'glpi_itemvirtualmachines AS v',
            'INNER JOIN' => [
                'glpi_computers AS c'           => ['ON' => ['v' => 'items_id', 'c' => 'id']],
                'glpi_virtualmachinetypes AS t' => ['ON' => ['v' => 'virtualmachinetypes_id', 't' => 'id']],
            ],
            'LEFT JOIN'  => [
                'glpi_virtualmachinestates AS s' => ['ON' => ['v' => 'virtualmachinestates_id', 's' => 'id']],
            ],
            'WHERE'      => [
                'v.itemtype'    => Computer::class,
                'v.is_deleted'  => 0,
                // Comparaison insensible à la casse (interclassement de GLPI) : « docker » ou « Docker ».
                't.name'        => AgentMapper::VM_TYPE,
                'c.is_deleted'  => 0,
                'c.is_template' => 0,
                'c.entities_id' => $entities,
            ],
            'ORDER'      => ['v.items_id', 'v.name', 'v.id'],
        ]);
        $containers = [];
        $seen = [];
        foreach ($iterator as $row) {
            $computerId = (int) $row['items_id'];
            $name = trim((string) $row['name']);
            if ($name === '' || isset($seen[$computerId][$name])) {
                continue;
            }
            $seen[$computerId][$name] = true;
            $containers[$computerId][] = [
                'computers_id'  => $computerId,
                'computer_name' => (string) $row['computer_name'],
                'name'          => $name,
                'uuid'          => (string) $row['uuid'],
                'state'         => (string) ($row['state_name'] ?? ''),
            ];
        }

        return $containers;
    }

    /**
     * Conteneurs déjà connus d'une autre source sur chaque ordinateur : services actifs des hôtes et
     * nœuds des autres connexions rattachés à ces ordinateurs.
     *
     * @param list<int> $computerIds
     * @return array<int, array{uids: list<string>, names: list<string>, swarm: list<string>}>
     */
    private function knownElsewhere(int $connectionId, array $computerIds): array
    {
        global $DB;

        if ($computerIds === []) {
            return [];
        }
        $known = [];
        $nodes = $DB->request([
            'SELECT' => ['id', 'computers_id', 'role', 'endpoint_uid', 'plugin_dockerinventory_connections_id'],
            'FROM'   => Node::getTable(),
            'WHERE'  => [
                'computers_id' => $computerIds,
                'is_retired'   => 0,
                ['NOT' => ['plugin_dockerinventory_connections_id' => $connectionId]],
            ],
        ]);
        foreach ($nodes as $node) {
            $computerId = (int) $node['computers_id'];
            $known[$computerId] ??= ['uids' => [], 'names' => [], 'swarm' => []];
            if ($node['role'] === PortainerMapper::ROLE_STANDALONE) {
                $services = $DB->request([
                    'SELECT' => ['container_uids', 'container_names'],
                    'FROM'   => Service::getTable(),
                    'WHERE'  => [
                        'plugin_dockerinventory_connections_id' => (int) $node['plugin_dockerinventory_connections_id'],
                        'endpoint_uid'                          => (int) $node['endpoint_uid'],
                        'is_retired'                            => 0,
                    ],
                ]);
                foreach ($services as $service) {
                    $known[$computerId] = self::addKnown($known[$computerId], $service);
                }
                continue;
            }
            // Nœud Swarm (ou Kubernetes) : services qui ont une tâche sur ce nœud.
            $services = $DB->request([
                'SELECT'     => ['s.name', 's.container_uids', 's.container_names'],
                'FROM'       => InventoryStore::PLACEMENT_TABLE . ' AS sn',
                'INNER JOIN' => [
                    Service::getTable() . ' AS s' => [
                        'ON' => ['sn' => 'plugin_dockerinventory_services_id', 's' => 'id'],
                    ],
                ],
                'WHERE'      => ['sn.plugin_dockerinventory_nodes_id' => (int) $node['id'], 's.is_retired' => 0],
            ]);
            foreach ($services as $service) {
                $known[$computerId]['swarm'][] = (string) $service['name'];
                $known[$computerId] = self::addKnown($known[$computerId], $service);
            }
        }

        return $known;
    }

    /**
     * @param array{uids: list<string>, names: list<string>, swarm: list<string>} $known
     * @param array<string, mixed> $service
     * @return array{uids: list<string>, names: list<string>, swarm: list<string>}
     */
    private static function addKnown(array $known, array $service): array
    {
        $known['uids'] = array_merge($known['uids'], AgentMapper::split((string) $service['container_uids']));
        $known['names'] = array_merge($known['names'], AgentMapper::split((string) $service['container_names']));

        return $known;
    }

    /**
     * Contrôle proposé (#184), sans rien modifier : ordinateurs dont l'UUID est celui d'un conteneur
     * Docker inventorié, c'est-à-dire créés par l'option « Créer un ordinateur pour les machines
     * virtuelles » de l'inventaire. Avec $visibleOnly, seulement ceux que l'utilisateur peut lire.
     *
     * @return list<array{id: int, name: string, url: string}>
     */
    public static function containerComputers(
        Connection $connection,
        int $limit = self::COMPUTERS_MAX,
        bool $visibleOnly = true
    ): array {
        global $DB;

        $entities = self::entities($connection);
        if ($entities === []) {
            return [];
        }
        $iterator = $DB->request([
            'SELECT'     => ['c.id', 'c.name'],
            'DISTINCT'   => true,
            'FROM'       => 'glpi_computers AS c',
            'INNER JOIN' => [
                'glpi_itemvirtualmachines AS v' => ['ON' => ['v' => 'uuid', 'c' => 'uuid']],
                'glpi_virtualmachinetypes AS t' => ['ON' => ['v' => 'virtualmachinetypes_id', 't' => 'id']],
                'glpi_computers AS h'           => ['ON' => ['v' => 'items_id', 'h' => 'id']],
            ],
            'WHERE'      => [
                'v.itemtype'    => Computer::class,
                'v.is_deleted'  => 0,
                't.name'        => AgentMapper::VM_TYPE,
                'h.entities_id' => $entities,
                'c.is_deleted'  => 0,
                'c.is_template' => 0,
                ['NOT' => ['c.uuid' => '']],
                ['NOT' => ['c.uuid' => null]],
            ],
            'ORDER'      => 'c.name',
            'LIMIT'      => $limit,
        ]);
        $computers = [];
        $computer = new Computer();
        foreach ($iterator as $row) {
            $id = (int) $row['id'];
            if ($visibleOnly && !$computer->can($id, READ)) {
                continue;
            }
            $computers[] = ['id' => $id, 'name' => (string) $row['name'], 'url' => Computer::getFormURLWithID($id)];
        }

        return $computers;
    }

    /**
     * « Tester la connexion » : rien à joindre ; état des réglages de l'inventaire et conteneurs visibles.
     *
     * @return array{ok: bool, message: string, warning?: bool}
     */
    public static function test(Connection $connection): array
    {
        $settings = self::inventorySettings();
        $containers = self::containers(self::entities($connection));
        $count = array_sum(array_map('count', $containers));
        $message = sprintf(
            __('%1$d conteneur(s) Docker sur %2$d ordinateur(s) inventorié(s) par l’agent GLPI.', 'dockerinventory'),
            $count,
            count($containers)
        );
        if (!$settings['import_vm']) {
            return [
                'ok'      => true,
                'warning' => true,
                'message' => $message . ' ' . Connection::warningLabels()[self::WARNING_IMPORT_VM_OFF],
            ];
        }

        return ['ok' => true, 'warning' => $count === 0, 'message' => $message];
    }
}

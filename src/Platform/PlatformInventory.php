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

namespace GlpiPlugin\Dockerinventory\Platform;

use Computer;
use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Docker\EngineClient;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Node;

/**
 * Plateforme (#201) lue dans l'inventaire : versions du serveur, des kubelets, des runtimes et de
 * Docker Engine des connexions actives, et objets Kubernetes à migrer (table
 * glpi_plugin_dockerinventory_apimigrations, remplie par l'import). Aucun appel : les versions sont
 * celles des imports, les dates celles du cache de la fin de support.
 *
 * @phpstan-import-type Migration from PlatformRules
 * @phpstan-type Component array{connections_id: int, connection: string, component: string,
 *     runtime: string, version: string, product: string, nodes: list<string>, distribution: bool,
 *     skew: string|null, server: string, eol: array<string, mixed>}
 */
final class PlatformInventory
{
    public const MIGRATIONS_TABLE = 'glpi_plugin_dockerinventory_apimigrations';

    /**
     * Objets à migrer d'une connexion : les lignes des types lus en entier sont remplacées, celles
     * d'un type illisible sont gardées.
     *
     * @param list<string> $readKinds Types lus en entier.
     * @param list<Migration> $migrations
     */
    public static function replaceMigrations(
        int $connectionId,
        array $readKinds,
        array $migrations,
        string $now
    ): void {
        global $DB;

        if ($readKinds === []) {
            return;
        }
        $DB->delete(self::MIGRATIONS_TABLE, [
            'plugin_dockerinventory_connections_id' => $connectionId,
            'kind'                                  => $readKinds,
        ]);
        foreach ($migrations as $migration) {
            if (in_array($migration['kind'], $readKinds, true)) {
                $DB->insert(self::MIGRATIONS_TABLE, $migration + [
                    'plugin_dockerinventory_connections_id' => $connectionId,
                    'date_mod'                              => $now,
                ]);
            }
        }
    }

    /**
     * Versions de la plateforme, les plus graves d'abord.
     *
     * @param bool $restrict Limiter aux entités de la session (affichage) ; faux pour les tâches.
     * @param int|null $connectionId Une seule connexion.
     * @return list<Component>
     */
    public static function components(
        LifecycleChecker $checker,
        bool $restrict = true,
        ?int $connectionId = null
    ): array {
        global $DB;

        $components = [];
        $connections = self::connections($restrict, $connectionId);
        foreach ($connections as $id => $connection) {
            if ($connection['server'] !== '') {
                self::add($components, $connection, PlatformRules::COMPONENT_SERVER, '', $connection['server'], '');
            }
        }
        if ($connections !== []) {
            $iterator = $DB->request([
                'FROM'  => Node::getTable(),
                'WHERE' => [
                    'plugin_dockerinventory_connections_id' => array_keys($connections),
                    'is_retired'                            => 0,
                    ['NOT' => ['engine_version' => '']],
                ],
                'ORDER' => 'hostname',
            ]);
            foreach ($iterator as $row) {
                $connection = $connections[(int) $row['plugin_dockerinventory_connections_id']];
                foreach (self::nodeComponents((string) $row['role'], (string) $row['engine_version']) as $part) {
                    self::add(
                        $components,
                        $connection,
                        $part['component'],
                        $part['runtime'],
                        $part['version'],
                        (string) $row['hostname']
                    );
                }
            }
        }
        $result = [];
        foreach ($components as $component) {
            $component['eol'] = self::evaluate($checker, $component['product'], $component['version']);
            $result[] = $component;
        }
        usort($result, static fn (array $a, array $b): int => [
            $a['skew'] === null ? 1 : 0,
            CycleMatcher::severity((string) $a['eol']['status_code']),
            $a['connection'],
            $a['component'],
            $a['version'],
        ] <=> [
            $b['skew'] === null ? 1 : 0,
            CycleMatcher::severity((string) $b['eol']['status_code']),
            $b['connection'],
            $b['component'],
            $b['version'],
        ]);

        return $result;
    }

    /**
     * Composants d'un nœud d'après son rôle et la version enregistrée.
     *
     * @return list<array{component: string, runtime: string, version: string}>
     */
    public static function nodeComponents(string $role, string $engineVersion): array
    {
        if ($engineVersion === '') {
            return [];
        }
        if (str_starts_with($engineVersion, EngineClient::PODMAN . ' ')) {
            return [['component' => PlatformRules::COMPONENT_RUNTIME, 'runtime' => 'podman',
                'version' => substr($engineVersion, strlen(EngineClient::PODMAN) + 1)]];
        }
        if (!str_starts_with($role, 'k8s_')) {
            return [['component' => PlatformRules::COMPONENT_DOCKER, 'runtime' => '', 'version' => $engineVersion]];
        }
        $versions = PlatformRules::nodeVersions($engineVersion);
        $parts = [];
        if ($versions['kubelet'] !== '') {
            $parts[] = ['component' => PlatformRules::COMPONENT_KUBELET, 'runtime' => '',
                'version' => $versions['kubelet']];
        }
        if ($versions['runtime'] !== '') {
            $parts[] = ['component' => PlatformRules::COMPONENT_RUNTIME, 'runtime' => $versions['runtime'],
                'version' => $versions['runtime_version']];
        }

        return $parts;
    }

    /**
     * Fin de support d'une version (« v1.31.4+k3s1 » : branche 1.31 du calendrier amont).
     *
     * @return array<string, mixed> Valeurs de LifecycleProduct::present().
     */
    public static function evaluate(LifecycleChecker $checker, string $product, string $version): array
    {
        $parsed = PlatformRules::version($version);
        $eol = LifecycleProduct::present($checker->evaluateProduct($product, $parsed['version'] ?? ''));
        if ($product === '' && $eol['reason'] === CycleMatcher::REASON_NO_PRODUCT) {
            $eol['detail'] = __('Aucun calendrier de fin de support connu pour ce composant.', 'dockerinventory');
        }

        return $eol;
    }

    /**
     * Objets à migrer, les API déjà retirées de la version du serveur d'abord.
     *
     * @return list<array{connections_id: int, connection: string, kind: string, namespace: string,
     *     name: string, api_version: string, removed_in: string, removed: bool, source: string,
     *     manager: string}>
     */
    public static function migrations(bool $restrict = true, ?int $connectionId = null): array
    {
        global $DB;

        $connections = self::connections($restrict, $connectionId);
        if ($connections === []) {
            return [];
        }
        $rows = [];
        $iterator = $DB->request([
            'FROM'  => self::MIGRATIONS_TABLE,
            'WHERE' => ['plugin_dockerinventory_connections_id' => array_keys($connections)],
            'ORDER' => ['namespace', 'name', 'api_version'],
        ]);
        foreach ($iterator as $row) {
            $connection = $connections[(int) $row['plugin_dockerinventory_connections_id']];
            $rows[] = [
                'connections_id' => $connection['id'],
                'connection'     => $connection['name'],
                'kind'           => (string) $row['kind'],
                'namespace'      => (string) $row['namespace'],
                'name'           => (string) $row['name'],
                'api_version'    => (string) $row['api_version'],
                'removed_in'     => (string) $row['removed_in'],
                'removed'        => PlatformRules::isRemovedOn($connection['server'], (string) $row['removed_in']),
                'source'         => (string) $row['source'],
                'manager'        => (string) $row['manager'],
            ];
        }
        usort($rows, static fn (array $a, array $b): int => [$b['removed'], $a['connection']]
            <=> [$a['removed'], $b['connection']]);

        return $rows;
    }

    /**
     * Produits de la source des cycles de vie des versions relevées (lecture une fois par jour).
     *
     * @return list<string>
     */
    public static function products(): array
    {
        global $DB;

        $connections = self::connections(false, null);
        $products = [];
        foreach ($connections as $connection) {
            if ($connection['server'] !== '') {
                $products[PlatformRules::PRODUCT_KUBERNETES] = true;
            }
        }
        if ($connections !== []) {
            $iterator = $DB->request([
                'SELECT' => ['role', 'engine_version'],
                'FROM'   => Node::getTable(),
                'WHERE'  => [
                    'plugin_dockerinventory_connections_id' => array_keys($connections),
                    'is_retired'                            => 0,
                ],
            ]);
            foreach ($iterator as $row) {
                foreach (self::nodeComponents((string) $row['role'], (string) $row['engine_version']) as $part) {
                    $product = PlatformRules::product($part['component'], $part['runtime']);
                    if ($product !== '') {
                        $products[$product] = true;
                    }
                }
            }
        }

        return array_keys($products);
    }

    /**
     * Versions d'un nœud pour l'onglet d'un ordinateur : fin de support et décalage.
     *
     * @return list<array{component: string, runtime: string, version: string, skew: string|null,
     *     eol: array<string, mixed>}>
     */
    public static function forNode(
        LifecycleChecker $checker,
        string $role,
        string $engineVersion,
        string $server
    ): array {
        $result = [];
        foreach (self::nodeComponents($role, $engineVersion) as $part) {
            $result[] = $part + [
                'skew' => $part['component'] === PlatformRules::COMPONENT_KUBELET
                    ? PlatformRules::skew($server, $part['version']) : null,
                'eol'  => self::evaluate(
                    $checker,
                    PlatformRules::product($part['component'], $part['runtime']),
                    $part['version']
                ),
            ];
        }

        return $result;
    }

    /**
     * Liens vers les ordinateurs d'un composant : seulement ceux que l'utilisateur peut lire.
     *
     * @param int $connectionId
     * @param list<string> $hostnames
     * @return list<array{hostname: string, url: string}>
     */
    public static function hosts(int $connectionId, array $hostnames): array
    {
        global $DB;

        $urls = [];
        $iterator = $DB->request([
            'SELECT' => ['hostname', 'computers_id'],
            'FROM'   => Node::getTable(),
            'WHERE'  => [
                'plugin_dockerinventory_connections_id' => $connectionId,
                'computers_id'                          => ['>', 0],
                'is_retired'                            => 0,
            ],
        ]);
        foreach ($iterator as $row) {
            $computer = new Computer();
            if ($computer->can((int) $row['computers_id'], READ)) {
                $urls[(string) $row['hostname']] = Computer::getFormURLWithID((int) $row['computers_id']);
            }
        }

        return array_map(
            static fn (string $hostname): array => ['hostname' => $hostname, 'url' => $urls[$hostname] ?? ''],
            $hostnames
        );
    }

    /**
     * Connexions actives, avec la version du serveur Kubernetes.
     *
     * @return array<int, array{id: int, name: string, server: string}>
     */
    private static function connections(bool $restrict, ?int $connectionId): array
    {
        global $DB;

        $where = ['is_active' => 1, 'type' => Connection::WORKLOAD_TYPES];
        if ($connectionId !== null) {
            $where['id'] = $connectionId;
        }
        if ($restrict) {
            $where += (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true);
        }
        $connections = [];
        foreach ($DB->request(['FROM' => Connection::getTable(), 'WHERE' => $where]) as $row) {
            $connections[(int) $row['id']] = [
                'id'     => (int) $row['id'],
                'name'   => (string) $row['name'],
                'server' => (string) $row['type'] === Connection::TYPE_KUBERNETES
                    ? (string) ($row['k8s_server_version'] ?? '') : '',
            ];
        }

        return $connections;
    }

    /**
     * @param array<string, array<string, mixed>> $components
     * @param array{id: int, name: string, server: string} $connection
     */
    private static function add(
        array &$components,
        array $connection,
        string $component,
        string $runtime,
        string $version,
        string $hostname
    ): void {
        $key = $connection['id'] . '|' . $component . '|' . $runtime . '|' . $version;
        $components[$key] ??= [
            'connections_id' => $connection['id'],
            'connection'     => $connection['name'],
            'component'      => $component,
            'runtime'        => $runtime,
            'version'        => $version,
            'product'        => PlatformRules::product($component, $runtime),
            'nodes'          => [],
            'distribution'   => (PlatformRules::version($version)['suffix'] ?? '') !== '',
            'skew'           => $component === PlatformRules::COMPONENT_KUBELET
                ? PlatformRules::skew($connection['server'], $version) : null,
            'server'         => $connection['server'],
        ];
        if ($hostname !== '') {
            $components[$key]['nodes'][] = $hostname;
        }
    }
}

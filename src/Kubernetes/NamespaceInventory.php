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

namespace GlpiPlugin\Dockerinventory\Kubernetes;

use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;

/**
 * Protections des namespaces Kubernetes (#199) enregistrées par l'import : niveaux Pod Security,
 * politiques réseau et charges non couvertes (NamespacePosture). `netpol_read` à 0 : politiques non
 * lues (droit absent, erreur), à ne jamais confondre avec « aucune politique ».
 *
 * @phpstan-import-type Network from NamespacePosture
 * @phpstan-type NamespaceRow array{name: string, enforce: string, audit: string, warn: string,
 *     workloads: int, network: Network|null}
 * @phpstan-type Stored array{connections_id: int, connection: string, connection_url: string,
 *     entities_id: int, name: string, enforce: string, audit: string, warn: string, enforced: bool,
 *     netpol_read: bool, netpol_count: int, deny_ingress: bool, deny_egress: bool, workloads: int,
 *     uncovered_ingress: list<string>, uncovered_egress: list<string>, date_mod: string}
 */
final class NamespaceInventory
{
    public const TABLE = 'glpi_plugin_dockerinventory_k8snamespaces';

    /**
     * Remplace les namespaces d'une connexion par ceux du dernier import.
     *
     * @param list<NamespaceRow> $rows
     */
    public static function replace(int $connectionId, array $rows, string $now): void
    {
        global $DB;

        $DB->delete(self::TABLE, ['plugin_dockerinventory_connections_id' => $connectionId]);
        foreach ($rows as $row) {
            $network = $row['network'];
            $DB->insert(self::TABLE, [
                'plugin_dockerinventory_connections_id' => $connectionId,
                'name'              => mb_substr($row['name'], 0, 255),
                'pss_enforce'       => $row['enforce'],
                'pss_audit'         => $row['audit'],
                'pss_warn'          => $row['warn'],
                'netpol_read'       => (int) ($network !== null),
                'netpol_count'      => $network['count'] ?? 0,
                'deny_ingress'      => (int) ($network['deny_ingress'] ?? false),
                'deny_egress'       => (int) ($network['deny_egress'] ?? false),
                'workloads'         => $row['workloads'],
                'uncovered_ingress' => (string) json_encode($network['uncovered_ingress'] ?? []),
                'uncovered_egress'  => (string) json_encode($network['uncovered_egress'] ?? []),
                'date_mod'          => $now,
            ]);
        }
    }

    /**
     * Namespaces des connexions Kubernetes actives des entités de la session, les moins protégés
     * d'abord (sans politique réseau, puis sans Pod Security imposé).
     *
     * @return list<Stored>
     */
    public static function visible(): array
    {
        global $DB;

        $connections = self::connections();
        if ($connections === []) {
            return [];
        }
        $rows = [];
        $iterator = $DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['plugin_dockerinventory_connections_id' => array_keys($connections)],
            'ORDER' => 'name',
        ]);
        foreach ($iterator as $row) {
            $rows[] = $connections[(int) $row['plugin_dockerinventory_connections_id']] + [
                'name'              => (string) $row['name'],
                'enforce'           => (string) $row['pss_enforce'],
                'audit'             => (string) $row['pss_audit'],
                'warn'              => (string) $row['pss_warn'],
                'enforced'          => NamespacePosture::isEnforced((string) $row['pss_enforce']),
                'netpol_read'       => (bool) $row['netpol_read'],
                'netpol_count'      => (int) $row['netpol_count'],
                'deny_ingress'      => (bool) $row['deny_ingress'],
                'deny_egress'       => (bool) $row['deny_egress'],
                'workloads'         => (int) $row['workloads'],
                'uncovered_ingress' => self::names((string) $row['uncovered_ingress']),
                'uncovered_egress'  => self::names((string) $row['uncovered_egress']),
                'date_mod'          => (string) ($row['date_mod'] ?? ''),
            ];
        }
        $rank = static fn (array $r): int => ($r['netpol_read'] && $r['netpol_count'] === 0 ? 0 : 2)
            + ($r['enforced'] ? 1 : 0);
        usort($rows, static fn (array $a, array $b): int => [$rank($a), $a['connection'], $a['name']]
            <=> [$rank($b), $b['connection'], $b['name']]);

        return $rows;
    }

    /**
     * Connexions Kubernetes actives des entités de la session.
     *
     * @return array<int, array{connections_id: int, connection: string, connection_url: string, entities_id: int}>
     */
    public static function connections(): array
    {
        global $DB;

        $table = Connection::getTable();
        $connections = [];
        $where = ['type' => Connection::TYPE_KUBERNETES, 'is_active' => 1]
            + (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true);
        foreach ($DB->request(['FROM' => $table, 'WHERE' => $where]) as $row) {
            $id = (int) $row['id'];
            $connection = new Connection();
            $connections[$id] = [
                'connections_id' => $id,
                'connection'     => (string) $row['name'],
                // Lien seulement pour qui peut lire la connexion.
                'connection_url' => $connection->can($id, READ) ? Connection::getFormURLWithID($id) : '',
                'entities_id'    => (int) $row['entities_id'],
            ];
        }

        return $connections;
    }

    /**
     * @return list<string>
     */
    private static function names(string $json): array
    {
        $data = json_decode($json, true);

        return is_array($data) ? array_values(array_filter($data, 'is_string')) : [];
    }
}

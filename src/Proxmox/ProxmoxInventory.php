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

namespace GlpiPlugin\Dockerinventory\Proxmox;

use Computer;
use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Conteneurs LXC et modèles de Proxmox VE enregistrés par le dernier import (#82) : ordinateur GLPI
 * rattaché, système et fin de support, dernière sauvegarde connue de GRC Manager.
 */
final class ProxmoxInventory
{
    /** Option de recherche « Rattaché à un ordinateur » de la liste des services. */
    public const SEARCH_OPTION_COMPUTER = 27;

    /**
     * Nom et version du système relevés par GLPI sur un ordinateur, vides s'ils sont inconnus.
     *
     * @return array{string, string}
     */
    public static function operatingSystem(int $computerId): array
    {
        global $DB;

        if ($computerId <= 0) {
            return ['', ''];
        }
        $row = $DB->request([
            'SELECT'    => ['o.name AS os', 'v.name AS version'],
            'FROM'      => 'glpi_items_operatingsystems AS i',
            'LEFT JOIN' => [
                'glpi_operatingsystems AS o'        => ['ON' => ['i' => 'operatingsystems_id', 'o' => 'id']],
                'glpi_operatingsystemversions AS v' => ['ON' => ['i' => 'operatingsystemversions_id', 'v' => 'id']],
            ],
            'WHERE'     => ['i.itemtype' => Computer::class, 'i.items_id' => $computerId, 'i.is_deleted' => 0],
            'ORDER'     => 'i.id',
            'LIMIT'     => 1,
        ])->current();

        return is_array($row) ? [(string) $row['os'], (string) $row['version']] : ['', ''];
    }

    /**
     * Produits de la source des cycles de vie à lire pour les conteneurs et les modèles.
     *
     * @return list<string>
     */
    public static function products(): array
    {
        global $DB;

        $products = [];
        $where = ['is_retired' => 0, ['NOT' => ['os_product' => '']]];
        foreach (
            $DB->request([
                'SELECT' => ['os_product'], 'DISTINCT' => true, 'FROM' => Service::getTable(), 'WHERE' => $where,
            ]) as $row
        ) {
            $products[] = (string) $row['os_product'];
        }
        foreach (self::templates(false) as $template) {
            $products[] = $template['product'];
        }

        return array_values(array_unique(array_filter($products)));
    }

    /**
     * Systèmes des conteneurs actifs et modèles visibles, les plus urgents d'abord, avec leur fin de
     * support.
     *
     * @return array{containers: list<array<string, mixed>>, templates: list<array<string, mixed>>}
     */
    public static function endOfSupport(LifecycleChecker $checker): array
    {
        global $DB;

        $containers = [];
        $iterator = $DB->request([
            'SELECT' => ['id', 'name', 'endpoint_name', 'os_name', 'os_version', 'os_product'],
            'FROM'   => Service::getTable(),
            'WHERE'  => ['kind' => ProxmoxMapper::KIND, 'is_retired' => 0]
                + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true),
            'ORDER'  => ['name', 'id'],
        ]);
        foreach ($iterator as $row) {
            $containers[] = $row + [
                'url' => Service::getFormURLWithID((int) $row['id']),
                'eol' => self::eol($checker, (string) $row['os_product'], (string) $row['os_version']),
            ];
        }
        $templates = [];
        foreach (self::templates(true) as $template) {
            $templates[] = $template + ['eol' => self::eol($checker, $template['product'], $template['version'])];
        }

        return ['containers' => self::sort($containers), 'templates' => self::sort($templates)];
    }

    /**
     * Fin de support d'un système, prête à afficher. Version inconnue : jamais « maintenu ».
     *
     * @return array<string, mixed>
     */
    private static function eol(LifecycleChecker $checker, string $product, string $version): array
    {
        return LifecycleProduct::present($checker->evaluateProduct($product, $version));
    }

    /**
     * @param list<array<string, mixed>> $rows
     * @return list<array<string, mixed>>
     */
    private static function sort(array $rows): array
    {
        $order = array_flip([CycleMatcher::STATUS_EOL, CycleMatcher::STATUS_SOON, CycleMatcher::STATUS_UNKNOWN]);
        usort($rows, static fn (array $a, array $b): int => ($order[$a['eol']['status_code']] ?? 9)
            <=> ($order[$b['eol']['status_code']] ?? 9));

        return $rows;
    }

    /**
     * Modèles de conteneurs des connexions Proxmox VE.
     *
     * @param bool $restrict Limiter aux entités de la session (affichage).
     * @return list<array{connection: string, node: string, volid: string, name: string, product: string,
     *     version: string}>
     */
    private static function templates(bool $restrict): array
    {
        global $DB;

        $where = ['type' => Connection::TYPE_PROXMOX, 'is_active' => 1];
        if ($restrict) {
            $where += (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true);
        }
        $templates = [];
        $iterator = $DB->request([
            'SELECT' => ['name', 'pve_templates'], 'FROM' => Connection::getTable(), 'WHERE' => $where,
        ]);
        foreach ($iterator as $row) {
            $stored = json_decode((string) $row['pve_templates'], true);
            foreach (is_array($stored) ? $stored : [] as $template) {
                $templates[] = [
                    'connection' => (string) $row['name'],
                    'node'       => (string) ($template['node'] ?? ''),
                    'volid'      => (string) ($template['volid'] ?? ''),
                    'name'       => (string) ($template['name'] ?? ''),
                    'product'    => (string) ($template['product'] ?? ''),
                    'version'    => (string) ($template['version'] ?? ''),
                ];
            }
        }

        return $templates;
    }

    /**
     * Détail d'un conteneur LXC pour sa fiche, null pour un autre service.
     *
     * @param array<string, mixed> $row Ligne de la table des services.
     * @return array<string, mixed>|null
     */
    public static function present(array $row): ?array
    {
        if (($row['kind'] ?? '') !== ProxmoxMapper::KIND) {
            return null;
        }
        $details = json_decode((string) ($row['lxc'] ?? ''), true);
        $computerId = (int) ($row['computers_id'] ?? 0);
        $computer = new Computer();
        $visible = $computerId > 0 && $computer->can($computerId, READ);

        return [
            'details'     => is_array($details) ? $details : null,
            'os_name'     => (string) ($row['os_name'] ?? ''),
            'os_version'  => (string) ($row['os_version'] ?? ''),
            'eol'         => self::eol(
                LifecycleChecker::current(),
                (string) ($row['os_product'] ?? ''),
                (string) ($row['os_version'] ?? '')
            ),
            'is_linked'   => $computerId > 0,
            'computer'    => $visible ? [
                'name' => (string) $computer->fields['name'],
                'url'  => Computer::getFormURLWithID($computerId),
            ] : null,
            'backup'      => $visible ? self::backup($computer) : null,
        ];
    }

    /**
     * Dernière sauvegarde connue de l'ordinateur du conteneur, lue par GRC Manager (Proxmox Backup
     * Server...), null sans GRC Manager ou sans le droit de la voir (contrôlé par GRC Manager).
     *
     * @return array{status: string, last_success: string}|null
     */
    private static function backup(Computer $computer): ?array
    {
        $reader = ['\\GlpiPlugin\\Grcmanager\\BackupCoverage', 'assetBackupStatus'];
        if (!\Plugin::isPluginActive(Exposure::GRC_PLUGIN) || !is_callable($reader)) {
            return null;
        }
        $status = $reader($computer);

        return is_array($status) ? [
            'status'       => (string) ($status['status'] ?? ''),
            'last_success' => (string) ($status['last_success'] ?? ''),
        ] : null;
    }

    /**
     * Conteneurs LXC actifs visibles et nombre de ceux qu'aucun ordinateur GLPI ne représente.
     *
     * @return array{total: int, unlinked: int, unlinked_url: string}
     */
    public static function overview(): array
    {
        $where = ['kind' => ProxmoxMapper::KIND, 'is_retired' => 0]
            + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true);

        return [
            'total'        => countElementsInTable(Service::getTable(), $where),
            // Un modèle n'a pas à être inventorié.
            'unlinked'     => countElementsInTable(Service::getTable(), $where + [
                'computers_id' => 0,
                ['NOT' => ['state' => ProxmoxMapper::STATE_TEMPLATE]],
            ]),
            'unlinked_url' => Service::getSearchURL() . '?' . http_build_query([
                'criteria' => [
                    ['field' => 18, 'searchtype' => 'equals', 'value' => ProxmoxMapper::KIND],
                    [
                        'link'       => 'AND',
                        'field'      => self::SEARCH_OPTION_COMPUTER,
                        'searchtype' => 'equals',
                        'value'      => 0,
                    ],
                    [
                        'link'       => 'AND NOT',
                        'field'      => 19,
                        'searchtype' => 'contains',
                        'value'      => '^' . ProxmoxMapper::STATE_TEMPLATE . '$',
                    ],
                    ['link' => 'AND', 'field' => 10, 'searchtype' => 'equals', 'value' => 0],
                ],
                'reset'    => 'reset',
            ]),
        ];
    }
}

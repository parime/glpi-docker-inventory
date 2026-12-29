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

namespace GlpiPlugin\Dockerinventory;

use DbUtils;
use GlpiPlugin\Dockerinventory\Benchmark\BenchmarkParser;
use GlpiPlugin\Dockerinventory\Compat\Base\BenchmarkBase;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use Session;

/**
 * Banc de conformité importé (#75) : rapport de Docker Bench for Security, de kube-bench (rattaché
 * à un nœud inventorié) ou de Kubescape (rattaché à un cluster Kubernetes), déposé par une
 * personne. Chaque dépôt est gardé, pour voir l'évolution d'un import à l'autre. Rien n'est lancé.
 *
 * Droits : ceux des analyses importées (ImageScan), lecture des services, importer (CREATE) et
 * supprimer (PURGE). Le rapport prend l'entité de la connexion du nœud ou du cluster.
 */
class Benchmark extends BenchmarkBase
{
    /** Droit des analyses importées. */
    public const RIGHTNAME = ImageScan::RIGHTNAME;

    public const TARGET_NODE = 'node';
    public const TARGET_CLUSTER = 'cluster';

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Bancs de conformité', 'dockerinventory')
            : __('Banc de conformité', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-clipboard-check';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canUpdate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return ImageScan::canPurge();
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_BENCHMARKS;
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/benchmark.form.php';
    }

    /**
     * @return array<string, array{label: string, icon: string, command: string}>
     */
    public static function toolInfos(): array
    {
        return [
            BenchmarkParser::TOOL_DOCKER_BENCH => [
                'label'   => 'Docker Bench for Security',
                'icon'    => 'ti ti-brand-docker',
                'command' => 'sh docker-bench-security.sh -l rapport.log  # => rapport.log.json',
            ],
            BenchmarkParser::TOOL_KUBE_BENCH => [
                'label'   => 'kube-bench',
                'icon'    => 'ti ti-brand-kubernetes',
                'command' => 'kube-bench run --json --outputfile rapport.json',
            ],
            BenchmarkParser::TOOL_KUBESCAPE => [
                'label'   => 'Kubescape',
                'icon'    => 'ti ti-shield-search',
                'command' => 'kubescape scan --format json --output rapport.json',
            ],
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            ScanReportException::UNKNOWN_FORMAT => __(
                'Format non reconnu : sortie JSON de Docker Bench for Security, de kube-bench ou de Kubescape '
                . 'attendue.',
                'dockerinventory'
            ),
            ScanReportException::TOO_MANY => sprintf(
                __('Le rapport compte plus de %d contrôles.', 'dockerinventory'),
                BenchmarkParser::MAX_CHECKS
            ),
        ] + ImageScan::errorLabels();
    }

    /**
     * Nœuds et clusters auxquels un rapport peut être rattaché : ceux des connexions des entités
     * actives (sans les entités parentes, dans lesquelles l'utilisateur n'écrit pas).
     *
     * @return array<string, array<string, array{name: string, connection: string, connections_id: int,
     *     nodes_id: int, entities_id: int, is_recursive: int}>> Type de cible => « type:id » => cible.
     */
    public static function targets(): array
    {
        global $DB;

        $connections = Connection::getTable();
        $restrict = (new DbUtils())->getEntitiesRestrictCriteria($connections, '', '', false);
        $targets = [self::TARGET_NODE => [], self::TARGET_CLUSTER => []];
        $nodes = Node::getTable();
        foreach (
            $DB->request([
                'SELECT'     => [
                    $nodes . '.id', $nodes . '.hostname', $nodes . '.plugin_dockerinventory_connections_id',
                    $connections . '.name AS connection_name', $connections . '.entities_id',
                    $connections . '.is_recursive',
                ],
                'FROM'       => $nodes,
                'INNER JOIN' => [
                    $connections => [
                        'ON' => [$nodes => 'plugin_dockerinventory_connections_id', $connections => 'id'],
                    ],
                ],
                'WHERE'      => [$nodes . '.is_retired' => 0] + $restrict,
                'ORDER'      => [$nodes . '.hostname', $nodes . '.id'],
            ]) as $row
        ) {
            $targets[self::TARGET_NODE][self::TARGET_NODE . ':' . $row['id']] = [
                'name'           => (string) $row['hostname'],
                'connection'     => (string) $row['connection_name'],
                'connections_id' => (int) $row['plugin_dockerinventory_connections_id'],
                'nodes_id'       => (int) $row['id'],
                'entities_id'    => (int) $row['entities_id'],
                'is_recursive'   => (int) $row['is_recursive'],
            ];
        }
        foreach (
            $DB->request([
                'SELECT' => ['id', 'name', 'entities_id', 'is_recursive'],
                'FROM'   => $connections,
                'WHERE'  => ['type' => Connection::TYPE_KUBERNETES] + $restrict,
                'ORDER'  => ['name', 'id'],
            ]) as $row
        ) {
            $targets[self::TARGET_CLUSTER][self::TARGET_CLUSTER . ':' . $row['id']] = [
                'name'           => (string) $row['name'],
                'connection'     => (string) $row['name'],
                'connections_id' => (int) $row['id'],
                'nodes_id'       => 0,
                'entities_id'    => (int) $row['entities_id'],
                'is_recursive'   => (int) $row['is_recursive'],
            ];
        }

        return $targets;
    }

    /**
     * @param string $target « node:ID » ou « cluster:ID », voir targets().
     * @return array{ok: bool, message: string, id: int}
     */
    public static function import(string $content, string $filename, string $target): array
    {
        if (!self::canCreate()) {
            return self::refusal(__('Vous n’avez pas le droit d’importer une analyse.', 'dockerinventory'));
        }
        try {
            $report = BenchmarkParser::parse($content);
        } catch (ScanReportException $e) {
            return self::refusal(self::errorLabels()[$e->reason] ?? __('Fichier refusé.', 'dockerinventory'));
        }
        $type = $report['tool'] === BenchmarkParser::TOOL_KUBESCAPE ? self::TARGET_CLUSTER : self::TARGET_NODE;
        $found = self::targets()[$type][$target] ?? null;
        if ($found === null) {
            return self::refusal($type === self::TARGET_CLUSTER
                ? __(
                    'Un rapport de Kubescape se rattache à un cluster Kubernetes : choisissez-en un.',
                    'dockerinventory'
                )
                : __(
                    'Un rapport de Docker Bench ou de kube-bench se rattache à un hôte ou à un nœud : '
                    . 'choisissez-en un.',
                    'dockerinventory'
                ));
        }
        $item = new self();
        $id = (int) $item->add([
            'name'          => mb_substr(self::toolInfos()[$report['tool']]['label'] . ' - ' . $found['name'], 0, 255),
            'entities_id'   => $found['entities_id'],
            'is_recursive'  => $found['is_recursive'],
            'tool'          => $report['tool'],
            'tool_version'  => $report['tool_version'],
            'benchmark'     => $report['benchmark'],
            'scope'         => $report['scope'],
            'target_name'   => $found['name'],
            'plugin_dockerinventory_connections_id' => $found['connections_id'],
            'plugin_dockerinventory_nodes_id'       => $found['nodes_id'],
            'scan_date'     => $report['scan_date'],
            'passed'        => $report['passed'],
            'failed'        => $report['failed'],
            'unchecked'     => $report['unchecked'],
            'sections'      => (string) json_encode(
                $report['sections'],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
            ),
            'filename'      => mb_substr(basename(str_replace('\\', '/', $filename)), 0, 255),
            'users_id'      => (int) Session::getLoginUserID(),
        ]);

        return $id > 0
            ? ['ok' => true, 'message' => sprintf(
                __('Rapport importé : %1$s, %2$d contrôles en échec.', 'dockerinventory'),
                $item->fields['name'],
                $report['failed']
            ), 'id' => $id]
            : self::refusal(__('L’analyse n’a pas pu être enregistrée.', 'dockerinventory'));
    }

    /**
     * Supprime un rapport visible (entités actives).
     */
    public static function remove(int $id): bool
    {
        $report = new self();

        return self::canPurge() && $report->can($id, PURGE) && $report->delete(['id' => $id], true);
    }

    /**
     * Séries de rapports visibles (même outil, même cible, même périmètre) : le dernier, détaillé et
     * comparé au précédent, puis l'historique. Les plus en échec d'abord.
     *
     * @param array<string, mixed> $where Critères supplémentaires sur la table des rapports.
     * @return list<array<string, mixed>>
     */
    public static function series(array $where = []): array
    {
        global $DB;

        $table = self::getTable();
        $series = [];
        // Sans le détail : lu seulement pour les deux derniers rapports de chaque série.
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'tool', 'tool_version', 'benchmark', 'scope', 'target_name', 'scan_date', 'passed',
                    'failed', 'unchecked', 'filename', 'entities_id', 'date_creation',
                    'plugin_dockerinventory_connections_id', 'plugin_dockerinventory_nodes_id',
                ],
                'FROM'   => $table,
                'WHERE'  => $where + (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true),
                'ORDER'  => ['id DESC'],
            ]) as $row
        ) {
            $key = implode('|', [
                $row['tool'], $row['plugin_dockerinventory_connections_id'], $row['plugin_dockerinventory_nodes_id'],
                $row['scope'],
            ]);
            $series[$key][] = $row;
        }
        $result = [];
        foreach ($series as $rows) {
            $current = self::present($rows[0]);
            $current['sections'] = self::sections((int) $rows[0]['id']);
            $current['previous'] = null;
            if (isset($rows[1])) {
                $previous = self::present($rows[1]);
                $current['previous'] = $previous + BenchmarkParser::compare(
                    self::sections((int) $rows[1]['id']),
                    $current['sections']
                ) + [
                    'delta' => $current['rate'] !== null && $previous['rate'] !== null
                        ? $current['rate'] - $previous['rate'] : null,
                ];
            }
            $current['sections'] = array_map(static function (array $section): array {
                $by = static fn (string $status): array => array_values(array_filter(
                    $section['checks'],
                    static fn (array $check): bool => $check['status'] === $status
                ));
                $passed = count($by(BenchmarkParser::PASS));
                $failures = $by(BenchmarkParser::FAIL);

                return [
                    'id'        => $section['id'],
                    'title'     => $section['title'],
                    'passed'    => $passed,
                    'failed'    => count($failures),
                    'unchecked' => count($by(BenchmarkParser::UNCHECKED)),
                    'rate'      => BenchmarkParser::rate($passed, count($failures)),
                    'failures'  => $failures,
                ];
            }, $current['sections']);
            $current['history'] = array_map(self::present(...), $rows);
            $result[] = $current;
        }
        usort($result, static fn (array $a, array $b): int
            => [-$a['failed'], $a['target'], $a['tool_label']] <=> [-$b['failed'], $b['target'], $b['tool_label']]);

        return $result;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function present(array $row): array
    {
        $tool = self::toolInfos()[(string) $row['tool']] ?? ['label' => (string) $row['tool'], 'icon' => ''];

        return [
            'id'           => (int) $row['id'],
            'tool'         => (string) $row['tool'],
            'tool_label'   => $tool['label'],
            'icon'         => $tool['icon'],
            'tool_version' => (string) $row['tool_version'],
            'benchmark'    => (string) $row['benchmark'],
            'scope'        => (string) $row['scope'],
            'target'       => (string) $row['target_name'],
            'nodes_id'     => (int) $row['plugin_dockerinventory_nodes_id'],
            'scan_date'    => (string) ($row['scan_date'] ?? ''),
            'date'         => (string) ($row['date_creation'] ?? ''),
            'passed'       => (int) $row['passed'],
            'failed'       => (int) $row['failed'],
            'unchecked'    => (int) $row['unchecked'],
            'rate'         => BenchmarkParser::rate((int) $row['passed'], (int) $row['failed']),
            'filename'     => (string) $row['filename'],
            'entities_id'  => (int) $row['entities_id'],
        ];
    }

    /**
     * Sections et contrôles enregistrés d'un rapport.
     *
     * @return list<array{id: string, title: string, checks: list<array{id: string, title: string,
     *     status: string, manual: bool, resources: list<string>}>}>
     */
    private static function sections(int $id): array
    {
        global $DB;

        $query = ['SELECT' => ['sections'], 'FROM' => self::getTable(), 'WHERE' => ['id' => $id]];
        foreach ($DB->request($query) as $row) {
            $sections = json_decode((string) $row['sections'], true);

            return is_array($sections) ? $sections : [];
        }

        return [];
    }

    /**
     * @return array{ok: bool, message: string, id: int}
     */
    private static function refusal(string $message): array
    {
        return ['ok' => false, 'message' => $message, 'id' => 0];
    }
}

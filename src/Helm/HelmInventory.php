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

namespace GlpiPlugin\Dockerinventory\Helm;

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespaceInventory;
use GlpiPlugin\Dockerinventory\Version\TagSelector;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;

/**
 * Releases Helm des clusters Kubernetes (#88) : enregistrement par l'import, comparaison aux versions
 * publiées par les dépôts indiqués sur la connexion (au plus une lecture par jour), affichage.
 *
 * Les étiquettes ne disent pas de quel dépôt vient un chart, et deux dépôts peuvent avoir un chart de
 * même nom : la comparaison n'est faite qu'avec le premier dépôt qui publie la version déployée.
 *
 * @phpstan-import-type Release from HelmMapper
 * @phpstan-type Row array{name: string, namespace: string, chart: string, chart_version: string,
 *     app_version: string, latest_version: string, repository: string, check_status: string,
 *     date_check: string|null, last_seen: string}
 */
final class HelmInventory
{
    public const TABLE = 'glpi_plugin_dockerinventory_helmreleases';

    /** Comparaison (colonne check_status) ; vide : pas encore faite, ou aucun dépôt indiqué. */
    public const CHECK_DONE = 'done';
    public const CHECK_NOT_PUBLISHED = 'not_published';
    public const CHECK_UNREAD = 'unread';

    private const NO_CHECK = ['latest_version' => '', 'repository' => '', 'check_status' => '', 'date_check' => null];

    /**
     * Remplace les releases d'une connexion. Lecture partielle du cluster ($complete à faux) : celles
     * qui n'ont pas été revues sont gardées, avec leur ancienne date.
     *
     * @param list<Release> $releases
     * @return list<array{endpoint: string, code: string}> Dépôts de charts non lus.
     */
    public static function refresh(
        Connection $connection,
        array $releases,
        bool $complete,
        string $now,
        ?ChartRepository $repository = null
    ): array {
        global $DB;

        $where = ['plugin_dockerinventory_connections_id' => (int) $connection->getID()];
        $previous = [];
        foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => $where]) as $old) {
            $previous[self::key($old)] = array_intersect_key($old, self::NO_CHECK + [
                'name' => 1, 'namespace' => 1, 'chart' => 1, 'chart_version' => 1, 'app_version' => 1, 'last_seen' => 1,
            ]);
        }
        $rows = [];
        foreach ($releases as $release) {
            $key = self::key($release);
            $old = $previous[$key] ?? null;
            unset($previous[$key]);
            // Autre version déployée : à comparer de nouveau.
            $check = $old !== null && $old['chart_version'] === $release['chart_version']
                ? array_intersect_key($old, self::NO_CHECK)
                : self::NO_CHECK;
            $rows[] = $release + $check + ['last_seen' => $now];
        }
        if (!$complete) {
            $rows = array_merge($rows, array_values($previous));
        }
        /** @var list<Row> $rows */
        $urls = ChartRepository::urls((string) ($connection->fields['helm_repositories'] ?? ''));
        $warnings = [];
        $rows = self::compare($rows, $urls, $now, $repository ?? new ChartRepository(), $warnings);

        $DB->delete(self::TABLE, $where);
        foreach ($rows as $row) {
            $DB->insert(self::TABLE, $where + $row);
        }

        return $warnings;
    }

    /**
     * @param list<Row> $rows
     * @param list<string> $urls
     * @param list<array{endpoint: string, code: string}> $warnings
     * @return list<Row>
     */
    private static function compare(
        array $rows,
        array $urls,
        string $now,
        ChartRepository $repository,
        array &$warnings
    ): array {
        $yesterday = date('Y-m-d H:i:s', (int) strtotime($now) - DAY_TIMESTAMP);
        $due = [];
        foreach ($rows as $i => $row) {
            if ($urls === [] || $row['chart_version'] === '') {
                $rows[$i] = array_merge($row, self::NO_CHECK);
            } elseif ($row['check_status'] === self::CHECK_UNREAD || (string) $row['date_check'] <= $yesterday) {
                $due[$i] = $row;
            }
        }
        $unread = false;
        foreach ($urls as $url) {
            if ($due === []) {
                break;
            }
            try {
                $index = $repository->index($url);
                $versions = [];
                foreach ($due as $i => $row) {
                    $versions[$row['chart']] ??= ChartIndex::versions($index, $row['chart']);
                    $latest = self::latest($row['chart_version'], $versions[$row['chart']]);
                    if ($latest !== null) {
                        $rows[$i]['latest_version'] = $latest;
                        $rows[$i]['repository'] = $url;
                        $rows[$i]['check_status'] = self::CHECK_DONE;
                        $rows[$i]['date_check'] = $now;
                        unset($due[$i]);
                    }
                }
            } catch (HelmException $e) {
                $unread = true;
                $warnings[] = ['endpoint' => (string) parse_url($url, PHP_URL_HOST), 'code' => $e->getMessage()];
            }
        }
        foreach (array_keys($due) as $i) {
            $rows[$i] = array_merge($rows[$i], self::NO_CHECK, [
                'check_status' => $unread ? self::CHECK_UNREAD : self::CHECK_NOT_PUBLISHED,
                'date_check'   => $now,
            ]);
        }

        return $rows;
    }

    /**
     * Dernière version publiée, comparable à la version déployée ; null si le dépôt ne publie pas
     * cette dernière (« + » d'une version SemVer écrit « _ » dans l'étiquette).
     *
     * @param list<string> $versions
     */
    public static function latest(string $deployed, array $versions): ?string
    {
        $isDeployed = static fn (string $v): bool => str_replace('+', '_', $v) === $deployed;

        return array_filter($versions, $isDeployed) === [] ? null : TagSelector::latest($deployed, $versions);
    }

    /**
     * Dépôts modifiés sur la connexion : comparaisons à refaire au prochain import.
     */
    public static function forgetChecks(int $connectionId): void
    {
        global $DB;

        $DB->update(self::TABLE, self::NO_CHECK, ['plugin_dockerinventory_connections_id' => $connectionId]);
    }

    /**
     * Releases des connexions Kubernetes actives des entités de la session, les plus en retard d'abord.
     *
     * @return array{has_cluster: bool, outdated: int, rows: list<array<string, mixed>>}
     */
    public static function visible(): array
    {
        global $DB;

        $connections = NamespaceInventory::connections();
        $result = ['has_cluster' => $connections !== [], 'outdated' => 0, 'rows' => []];
        if ($connections === []) {
            return $result;
        }
        $iterator = $DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['plugin_dockerinventory_connections_id' => array_keys($connections)],
            'ORDER' => ['namespace', 'name', 'chart'],
        ]);
        foreach ($iterator as $row) {
            $gap = $row['check_status'] === self::CHECK_DONE
                ? VersionComparator::diff((string) $row['chart_version'], (string) $row['latest_version'])
                : null;
            $result['outdated'] += (int) ($gap !== null && $gap !== VersionComparator::GAP_NONE);
            $result['rows'][] = $connections[(int) $row['plugin_dockerinventory_connections_id']] + [
                'severity' => VersionComparator::severity($gap ?? VersionComparator::GAP_UNKNOWN),
                'gap'      => $gap !== null
                    ? ImageVersion::gapInfo($gap)
                    : self::uncheckedInfo((string) $row['check_status'], (string) $row['chart_version']),
            ] + $row;
        }
        usort($result['rows'], static fn (array $a, array $b): int => $a['severity'] <=> $b['severity']);

        return $result;
    }

    /**
     * Pastille d'une release non comparée, avec la raison.
     *
     * @return array{label: string, color: string, icon: string, help: string}
     */
    public static function uncheckedInfo(string $status, string $version): array
    {
        $help = match (true) {
            $version === '' => __(
                'Le chart ne donne pas sa version dans l’étiquette helm.sh/chart.',
                'dockerinventory'
            ),
            $status === self::CHECK_UNREAD => __(
                'Un dépôt de charts n’a pas pu être lu : nouvel essai à la prochaine lecture.',
                'dockerinventory'
            ),
            $status === self::CHECK_NOT_PUBLISHED => __(
                'Aucun des dépôts indiqués ne publie cette version de ce chart.',
                'dockerinventory'
            ),
            default => __(
                'Aucun dépôt de charts indiqué sur la connexion, ou import à venir.',
                'dockerinventory'
            ),
        };

        return ['help' => $help] + ImageVersion::gapInfo(VersionComparator::GAP_UNKNOWN);
    }

    /**
     * @param array<string, mixed> $row
     */
    private static function key(array $row): string
    {
        return $row['namespace'] . "\0" . $row['name'] . "\0" . $row['chart'];
    }
}

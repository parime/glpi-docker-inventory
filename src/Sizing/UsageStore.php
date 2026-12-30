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

namespace GlpiPlugin\Dockerinventory\Sizing;

use Glpi\DBAL\QueryFunction;

/**
 * Historique léger de la consommation des services (#93) : une ligne par service et par jour (nombre de
 * mesures, somme et maximum), gardée HISTORY_DAYS jours. Aucune mesure isolée n'est conservée.
 *
 * @phpstan-import-type Summary from SizingRules
 * @phpstan-type Counters array<string, array{0: int, 1: float}>
 * @phpstan-type Latest array{id: int, day: string, last_at: string, counters: Counters}
 * @phpstan-type Measure array{cpu: int|null, mem: int, counters?: Counters}
 */
final class UsageStore
{
    public const TABLE = 'glpi_plugin_dockerinventory_serviceusages';

    public const HISTORY_DAYS = 14;

    /** Mesures plus rapprochées ignorées : des lectures répétées sur clic ne gonflent pas le compte. */
    public const MIN_INTERVAL = 600;

    /**
     * Dernière ligne de chaque service de la connexion.
     *
     * @return array<int, Latest>
     */
    public static function latest(int $connectionId): array
    {
        global $DB;

        $latest = [];
        $rows = $DB->request([
            'SELECT' => ['id', 'plugin_dockerinventory_services_id', 'day', 'last_at', 'counters'],
            'FROM'   => self::TABLE,
            'WHERE'  => ['plugin_dockerinventory_connections_id' => $connectionId],
            'ORDER'  => ['day ASC'],
        ]);
        foreach ($rows as $row) {
            $counters = json_decode((string) $row['counters'], true);
            $latest[(int) $row['plugin_dockerinventory_services_id']] = [
                'id'       => (int) $row['id'],
                'day'      => (string) $row['day'],
                'last_at'  => (string) $row['last_at'],
                'counters' => is_array($counters) ? $counters : [],
            ];
        }

        return $latest;
    }

    /**
     * @param Latest|null $latest
     */
    public static function isDue(?array $latest, string $now): bool
    {
        return $latest === null || strtotime($now) - strtotime($latest['last_at']) >= self::MIN_INTERVAL;
    }

    /**
     * Ajoute une mesure à la ligne du jour de chaque service, puis oublie les jours trop anciens.
     *
     * @param array<int, Measure> $measures Service => mesure de son instance la plus chargée.
     * @param array<int, Latest> $latest
     */
    public static function record(int $connectionId, array $measures, array $latest, string $now): void
    {
        global $DB;

        $day = substr($now, 0, 10);
        foreach ($measures as $serviceId => $measure) {
            $last = $latest[$serviceId] ?? null;
            $row = $last !== null && $last['day'] === $day
                ? $DB->request(['FROM' => self::TABLE, 'WHERE' => ['id' => $last['id']]])->current()
                : null;
            $cpu = $measure['cpu'];
            $values = [
                'samples'     => (int) ($row['samples'] ?? 0) + 1,
                'cpu_samples' => (int) ($row['cpu_samples'] ?? 0) + ($cpu === null ? 0 : 1),
                'cpu_sum'     => (int) ($row['cpu_sum'] ?? 0) + (int) $cpu,
                'cpu_max'     => max((int) ($row['cpu_max'] ?? 0), (int) $cpu),
                'mem_sum'     => (int) ($row['mem_sum'] ?? 0) + $measure['mem'],
                'mem_max'     => max((int) ($row['mem_max'] ?? 0), $measure['mem']),
                'last_at'     => $now,
                'counters'    => isset($measure['counters']) ? (string) json_encode($measure['counters']) : null,
            ];
            if (is_array($row)) {
                $DB->update(self::TABLE, $values, ['id' => (int) $row['id']]);
                continue;
            }
            $DB->insert(self::TABLE, $values + [
                'plugin_dockerinventory_connections_id' => $connectionId,
                'plugin_dockerinventory_services_id'    => $serviceId,
                'day'                                   => $day,
                'first_at'                              => $now,
            ]);
        }
        $DB->delete(self::TABLE, [
            'plugin_dockerinventory_connections_id' => $connectionId,
            'day'                                   => ['<', self::firstDay($now)],
        ]);
    }

    /**
     * Mesures de l'historique, par service.
     *
     * @param array<string, mixed> $where Connexion ou services.
     * @return array<int, Summary>
     */
    public static function summaries(array $where, string $now): array
    {
        global $DB;

        $summaries = [];
        $rows = $DB->request([
            'SELECT'  => [
                'plugin_dockerinventory_services_id',
                QueryFunction::sum('samples', false, 'samples_total'),
                QueryFunction::sum('cpu_samples', false, 'cpu_samples_total'),
                QueryFunction::sum('cpu_sum', false, 'cpu_total'),
                QueryFunction::max('cpu_max', 'cpu_peak'),
                QueryFunction::sum('mem_sum', false, 'mem_total'),
                QueryFunction::max('mem_max', 'mem_peak'),
                QueryFunction::min('first_at', 'first_measure'),
                QueryFunction::max('last_at', 'last_measure'),
            ],
            'FROM'    => self::TABLE,
            'WHERE'   => $where + ['day' => ['>=', self::firstDay($now)]],
            'GROUPBY' => 'plugin_dockerinventory_services_id',
        ]);
        foreach ($rows as $row) {
            $samples = (int) $row['samples_total'];
            $cpuSamples = (int) $row['cpu_samples_total'];
            $summaries[(int) $row['plugin_dockerinventory_services_id']] = [
                'samples'     => $samples,
                'cpu_samples' => $cpuSamples,
                'cpu_avg'     => $cpuSamples > 0 ? intdiv((int) $row['cpu_total'], $cpuSamples) : null,
                'cpu_max'     => $cpuSamples > 0 ? (int) $row['cpu_peak'] : null,
                'mem_avg'     => $samples > 0 ? intdiv((int) $row['mem_total'], $samples) : 0,
                'mem_max'     => (int) $row['mem_peak'],
                'first_at'    => (string) $row['first_measure'],
                'last_at'     => (string) $row['last_measure'],
            ];
        }

        return $summaries;
    }

    /**
     * Mesure désactivée, connexion ou service supprimé : historique effacé.
     *
     * @param array<string, int> $where
     */
    public static function forget(array $where): void
    {
        global $DB;

        $DB->delete(self::TABLE, $where);
    }

    private static function firstDay(string $now): string
    {
        return date('Y-m-d', (int) strtotime($now) - self::HISTORY_DAYS * DAY_TIMESTAMP);
    }
}

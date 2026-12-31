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

use DbUtils;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesMapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Sizing\ResourceMapper;
use GlpiPlugin\Dockerinventory\Sizing\SizingRules;
use GlpiPlugin\Dockerinventory\Sizing\SizingSettings;
use GlpiPlugin\Dockerinventory\Sizing\UsageReader;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;

/**
 * Dimensionnement des services (#93) : réservations et limites comparées à la consommation mesurée.
 * Rapport seulement : rien n'est changé dans le cluster ni sur les hôtes.
 */
final class ServiceSizing
{
    public const SEARCH_OPTION = 30;
    public const SEARCH_OPTION_LIMITS = 31;

    /**
     * @return array<string, array{code: string, label: string, color: string, icon: string, help: string}>
     */
    public static function statusInfos(): array
    {
        $texts = [
            SizingRules::OVERSIZED => [
                __('Surdimensionné', 'dockerinventory'), 'warning', 'ti ti-arrows-minimize',
                __('Le service réserve nettement plus que son maximum mesuré.', 'dockerinventory'),
            ],
            SizingRules::ABOVE => [
                __('Au-dessus de la réservation', 'dockerinventory'), 'danger', 'ti ti-arrow-bar-to-up',
                __('Le service a consommé plus que ce qu’il réserve.', 'dockerinventory'),
            ],
            SizingRules::FIT => [
                __('Bien dimensionné', 'dockerinventory'), 'success', 'ti ti-circle-check',
                __('Réservation proche de la consommation mesurée.', 'dockerinventory'),
            ],
            SizingRules::INSUFFICIENT => [
                __('Mesures insuffisantes', 'dockerinventory'), 'info', 'ti ti-hourglass',
                __('Trop peu de mesures, ou sur une durée trop courte : rien n’est conclu.', 'dockerinventory'),
            ],
            SizingRules::NO_MEASURE => [
                __('Pas de mesure', 'dockerinventory'), 'secondary', 'ti ti-chart-dots',
                __('Réservation connue, consommation jamais mesurée.', 'dockerinventory'),
            ],
            SizingRules::NO_REFERENCE => [
                __('Ni réservation ni limite', 'dockerinventory'), 'secondary', 'ti ti-infinity',
                __('Rien à quoi comparer la consommation.', 'dockerinventory'),
            ],
            SizingRules::UNKNOWN => [
                __('Non évalué', 'dockerinventory'), 'secondary', 'ti ti-help-circle',
                __('Réservations et limites pas encore lues, ou non données par la source.', 'dockerinventory'),
            ],
        ];
        $infos = [];
        foreach ($texts as $code => [$label, $color, $icon, $help]) {
            $infos[$code] = ['code' => $code, 'label' => $label, 'color' => $color, 'icon' => $icon, 'help' => $help];
        }

        return $infos;
    }

    /**
     * @return array<string, string>
     */
    public static function limitLabels(): array
    {
        return [
            SizingRules::LIMITS_NONE    => __('Sans limite', 'dockerinventory'),
            SizingRules::LIMITS_PARTIAL => __('Processeur ou mémoire seulement', 'dockerinventory'),
            SizingRules::LIMITS_FULL    => __('Processeur et mémoire', 'dockerinventory'),
            ''                          => __('Non évalué', 'dockerinventory'),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            UsageReader::METRICS_ABSENT      => __(
                'ce cluster n’a pas l’API metrics.k8s.io (metrics-server n’est pas installé)',
                'dockerinventory'
            ),
            UsageReader::METRICS_UNAVAILABLE => __(
                'l’API metrics.k8s.io ne répond pas (metrics-server en panne ?)',
                'dockerinventory'
            ),
            UsageReader::METRICS_FORBIDDEN   => __(
                'le compte de service n’a pas le droit de lire les pods de metrics.k8s.io',
                'dockerinventory'
            ),
        ] + Connection::errorLabels();
    }

    /**
     * Fin du message d'un import : consommation mesurée, si la connexion la mesure.
     *
     * @param array<string, mixed> $report
     */
    public static function metricsMessage(array $report): string
    {
        $metrics = is_array($report['metrics'] ?? null) ? $report['metrics'] : [];
        if (empty($metrics['enabled'])) {
            return '';
        }
        $error = (string) ($metrics['error'] ?? '');
        $message = ' ' . sprintf(
            __('Consommation : %1$d service(s) mesuré(s), %2$d remis à la prochaine lecture.', 'dockerinventory'),
            (int) ($metrics['measured'] ?? 0),
            (int) ($metrics['skipped'] ?? 0)
        );

        return $error === '' ? $message : $message . ' ' . sprintf(
            __('Mesure impossible : %s. L’import n’est pas touché.', 'dockerinventory'),
            self::errorLabels()[$error] ?? $error
        );
    }

    /**
     * Recalcule le verdict des services actifs (d'une connexion, ou de toutes) ; seules les lignes qui
     * changent sont écrites.
     */
    public static function refresh(int $connectionId = 0): void
    {
        global $DB;

        $where = $connectionId > 0 ? ['plugin_dockerinventory_connections_id' => $connectionId] : [];
        $usages = UsageStore::summaries($where, self::now());
        $settings = SizingSettings::get();
        $rows = $DB->request([
            'SELECT' => ['id', 'resources', 'sizing_status', 'limits_status'],
            'FROM'   => Service::getTable(),
            'WHERE'  => ['is_retired' => 0] + $where,
        ]);
        foreach ($rows as $row) {
            $reserved = ResourceMapper::decode((string) $row['resources']);
            $verdict = SizingRules::assess($reserved, $usages[(int) $row['id']] ?? null, $settings);
            $values = [
                'sizing_status' => $verdict['status'],
                'limits_status' => SizingRules::limits($reserved),
            ];
            if ($values !== ['sizing_status' => $row['sizing_status'], 'limits_status' => $row['limits_status']]) {
                $DB->update(Service::getTable(), $values, ['id' => (int) $row['id']]);
            }
        }
    }

    /**
     * Détail d'un service pour sa fiche ; null si ses réservations n'ont jamais été lues ou s'il est retiré.
     *
     * @param array<string, mixed> $row Ligne de la table des services.
     * @return array<string, mixed>|null
     */
    public static function present(array $row): ?array
    {
        $reserved = ResourceMapper::decode((string) ($row['resources'] ?? ''));
        if ($reserved === null || (bool) ($row['is_retired'] ?? false)) {
            return null;
        }
        $id = (int) $row['id'];
        $usage = UsageStore::summaries(['plugin_dockerinventory_services_id' => $id], self::now())[$id] ?? null;
        $settings = SizingSettings::get();
        $verdict = SizingRules::assess($reserved, $usage, $settings);
        $infos = self::statusInfos();
        $labels = [
            SizingRules::CPU    => [__('Processeur', 'dockerinventory'), 'ti ti-cpu'],
            SizingRules::MEMORY => [__('Mémoire', 'dockerinventory'), 'ti ti-device-sd-card'],
        ];
        $lines = [];
        foreach ($labels as $code => [$label, $icon]) {
            $format = static fn (?int $value): string => match (true) {
                $value === null             => '',
                $code === SizingRules::CPU  => self::formatCpu($value),
                default                     => self::formatMemory($value),
            };
            $reference = $reserved[$code . '_request'] ?? $reserved[$code . '_limit'];
            $peak = $usage[$code . '_max'] ?? null;
            $lines[] = [
                'label'   => $label,
                'icon'    => $icon,
                'request' => $format($reserved[$code . '_request']),
                'limit'   => $format($reserved[$code . '_limit']),
                'average' => $format($usage[$code . '_avg'] ?? null),
                'peak'    => $format($peak),
                'percent' => $reference !== null && $peak !== null ? (int) round($peak * 100 / $reference) : null,
                'info'    => $infos[$verdict['resources'][$code]],
            ];
        }

        return [
            'info'         => $infos[$verdict['status']],
            'lines'        => $lines,
            'limits'       => SizingRules::limits($reserved),
            'samples'      => $usage['samples'] ?? 0,
            'first_at'     => $usage['first_at'] ?? '',
            'last_at'      => $usage['last_at'] ?? '',
            'settings'     => $settings,
            'history_days' => UsageStore::HISTORY_DAYS,
            'is_measured'  => self::isMeasured((int) $row['plugin_dockerinventory_connections_id']),
            'is_swarm'     => $row['kind'] === PortainerMapper::KIND_SWARM,
            'is_kubernetes' => in_array($row['kind'], KubernetesMapper::workloadKinds(), true),
        ];
    }

    /**
     * Services par verdict, pour l'en-tête de la liste ; vide tant qu'aucune connexion visible ne mesure
     * la consommation.
     *
     * @return array{rows: list<array{info: array<string, string>, count: int, url: string}>,
     *     unlimited: int, unlimited_url: string}|null
     */
    public static function overview(): ?array
    {
        $dbu = new DbUtils();
        $measured = countElementsInTable(
            Connection::getTable(),
            ['measure_usage' => 1] + $dbu->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true)
        );
        if ($measured === 0) {
            return null;
        }
        $entities = $dbu->getEntitiesRestrictCriteria(Service::getTable(), '', '', true);
        $rows = [];
        foreach (self::statusInfos() as $code => $info) {
            if ($code === SizingRules::UNKNOWN) {
                continue;
            }
            $rows[] = [
                'info'  => $info,
                'count' => countElementsInTable(
                    Service::getTable(),
                    ['is_retired' => 0, 'sizing_status' => $code] + $entities
                ),
                'url'   => self::searchURL(self::SEARCH_OPTION, $code),
            ];
        }

        return [
            'rows'          => $rows,
            'unlimited'     => countElementsInTable(
                Service::getTable(),
                ['is_retired' => 0, 'limits_status' => SizingRules::LIMITS_NONE] + $entities
            ),
            'unlimited_url' => self::searchURL(self::SEARCH_OPTION_LIMITS, SizingRules::LIMITS_NONE),
        ];
    }

    /**
     * Microcœurs => « 0,25 cœur » ; « moins de 0,01 » plutôt que zéro.
     */
    public static function formatCpu(int $micro): string
    {
        $cores = $micro / ResourceMapper::CORE;

        return sprintf(
            __('%s cœur(s)', 'dockerinventory'),
            $micro > 0 && $cores < 0.01
                ? '< ' . \Html::formatNumber(0.01, false, 2)
                : \Html::formatNumber($cores, false, 2)
        );
    }

    /**
     * Octets => « 512 Mio » (puissances de 1024, comme Kubernetes et Docker).
     */
    public static function formatMemory(int $bytes): string
    {
        $mebibytes = $bytes / 1048576;

        return $mebibytes >= 1024
            ? sprintf(__('%s Gio', 'dockerinventory'), \Html::formatNumber($mebibytes / 1024, false, 1))
            : sprintf(__('%s Mio', 'dockerinventory'), \Html::formatNumber($mebibytes, false, 0));
    }

    private static function searchURL(int $option, string $value): string
    {
        return Service::getSearchURL() . '?' . http_build_query([
            'criteria' => [
                ['field' => $option, 'searchtype' => 'equals', 'value' => $value],
                ['link' => 'AND', 'field' => 10, 'searchtype' => 'equals', 'value' => 0],
            ],
            'reset'    => 'reset',
        ]);
    }

    private static function isMeasured(int $connectionId): bool
    {
        return countElementsInTable(Connection::getTable(), ['id' => $connectionId, 'measure_usage' => 1]) > 0;
    }

    private static function now(): string
    {
        return (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
    }
}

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

namespace GlpiPlugin\Dockerinventory\Harbor;

use GlpiPlugin\Dockerinventory\Scan\ReportValuesTrait;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;

/**
 * Rapport détaillé des vulnérabilités d'un artefact Harbor (#92) => vulnérabilités enregistrées.
 * Fonctions pures, sans GLPI ; champ absent toléré, champ inconnu ignoré.
 *
 * Format, d'après les sources officielles :
 * - réponse : un rapport par type MIME, « vulnerabilities » (additions/vulnerabilities de
 *   https://github.com/goharbor/harbor/blob/main/api/v2.0/swagger.yaml) ;
 * - vulnérabilité : id, package, version, fix_version, severity, preferred_cvss (score_v3, score_v2,
 *   vector_v3, vector_v2), vendor_attributes (libre)
 *   (https://github.com/goharbor/harbor/blob/main/src/pkg/scan/vuln/report.go) ;
 * - Harbor n'a pas de champ CVSS v4. L'adaptateur Trivy range ses scores dans
 *   « vendor_attributes.CVSS.<source> » (https://github.com/goharbor/harbor-scanner-trivy) et Trivy
 *   nomme les siens V40Score et V40Vector
 *   (https://github.com/aquasecurity/trivy-db/blob/main/pkg/types/types.go) : le score v4 est lu là
 *   s'il y est, et n'est jamais déduit d'un score v3 ou v2.
 *
 * @phpstan-type Cvss array{version: string, score: float, source: string}
 * @phpstan-type Finding array{id: string, severity: string, package: string, installed: string,
 *     fixed: string, cvss: Cvss|null}
 */
final class HarborReportMapper
{
    use ReportValuesTrait;

    /** Version de CVSS => score et vecteur dans « vendor_attributes.CVSS.<source> ». */
    private const V4_SCORE = 'V40Score';
    private const V4_VECTOR = 'V40Vector';

    /**
     * Vulnérabilités du premier rapport de la réponse, sans doublon (même règle que Harbor :
     * identifiant, paquet et version), des plus graves aux moins graves ; les
     * ScanReportParser::MAX_STORED premières sont gardées. Null si la réponse n'a aucun rapport.
     *
     * @param array<mixed> $body
     * @return array{findings: list<Finding>, truncated: bool, cvss4: float|null}|null
     */
    public static function report(array $body): ?array
    {
        $vulnerabilities = null;
        foreach ($body as $report) {
            if (is_array($report) && array_key_exists('vulnerabilities', $report)) {
                $vulnerabilities = self::arr($report['vulnerabilities']);
                break;
            }
        }
        if ($vulnerabilities === null) {
            return null;
        }
        $findings = [];
        $highest = null;
        foreach ($vulnerabilities as $item) {
            $finding = self::finding(self::arr($item));
            if ($finding === null) {
                continue;
            }
            $findings[$finding['id'] . "\n" . $finding['package'] . "\n" . $finding['installed']] = $finding;
            if (self::isV4($finding['cvss'])) {
                $highest = max($highest ?? 0.0, $finding['cvss']['score']);
            }
        }
        $findings = array_values($findings);
        usort($findings, static fn (array $a, array $b): int => [
            HarborMapper::rank($a['severity']), $a['fixed'] === '', $a['id'], $a['package'],
        ] <=> [
            HarborMapper::rank($b['severity']), $b['fixed'] === '', $b['id'], $b['package'],
        ]);

        return [
            'findings'  => array_slice($findings, 0, ScanReportParser::MAX_STORED),
            'truncated' => count($findings) > ScanReportParser::MAX_STORED,
            'cvss4'     => $highest,
        ];
    }

    /**
     * @param array<mixed> $item
     * @return Finding|null
     */
    private static function finding(array $item): ?array
    {
        $id = self::str($item['id'] ?? '', 64);
        if ($id === '') {
            return null;
        }

        return [
            'id'        => $id,
            'severity'  => ScanReportParser::severity($item['severity'] ?? ''),
            'package'   => self::str($item['package'] ?? '', 128),
            'installed' => self::str($item['version'] ?? '', 64),
            'fixed'     => self::str($item['fix_version'] ?? '', 64),
            'cvss'      => self::cvss($item),
        ];
    }

    /**
     * Score CVSS affiché, avec sa version : le score v4 s'il est fourni (le plus haut des sources),
     * sinon le score v3, sinon v2 ; null sans score. Aucune conversion d'une version à l'autre.
     *
     * @param array<mixed> $item
     * @return Cvss|null
     */
    private static function cvss(array $item): ?array
    {
        $best = null;
        foreach (self::arr(self::arr($item['vendor_attributes'] ?? null)['CVSS'] ?? null) as $source => $values) {
            $values = self::arr($values);
            $score = self::score($values[self::V4_SCORE] ?? null);
            if ($score !== null && ($best === null || $score > $best['score'])) {
                $best = [
                    'version' => self::version($values[self::V4_VECTOR] ?? '', '4', '4.0'),
                    'score'   => $score,
                    'source'  => self::str($source, 32),
                ];
            }
        }
        if ($best !== null) {
            return $best;
        }
        $preferred = self::arr($item['preferred_cvss'] ?? null);
        foreach (['3' => 'v3', '2' => 'v2'] as $major => $suffix) {
            $score = self::score($preferred['score_' . $suffix] ?? null);
            if ($score !== null) {
                return [
                    'version' => self::version($preferred['vector_' . $suffix] ?? '', (string) $major, (string) $major),
                    'score'   => $score,
                    'source'  => '',
                ];
            }
        }

        return null;
    }

    /**
     * @param Cvss|null $cvss
     * @phpstan-assert-if-true Cvss $cvss
     */
    private static function isV4(?array $cvss): bool
    {
        return $cvss !== null && str_starts_with($cvss['version'], '4');
    }

    /**
     * Score entre 0 (exclu : Harbor et Trivy écrivent 0 quand le score manque) et 10, sinon null.
     */
    private static function score(mixed $value): ?float
    {
        if (!is_int($value) && !is_float($value) && !(is_string($value) && is_numeric($value))) {
            return null;
        }
        $score = round((float) $value, 1);

        return $score > 0.0 && $score <= 10.0 ? $score : null;
    }

    /**
     * Version précise lue dans le vecteur (« CVSS:3.1/AV:N... » => « 3.1 »), sinon $default.
     */
    private static function version(mixed $vector, string $major, string $default): string
    {
        $found = preg_match('#^CVSS:(\d\.\d)/#', self::str($vector, 200), $m) === 1 ? $m[1] : '';

        return str_starts_with($found, $major . '.') ? $found : $default;
    }
}

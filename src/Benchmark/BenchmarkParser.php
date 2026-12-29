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

namespace GlpiPlugin\Dockerinventory\Benchmark;

use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;

/**
 * Lecture des sorties JSON des bancs de conformité (#75) : Docker Bench for Security, kube-bench et
 * Kubescape. Fonctions pures, sans GLPI ; mêmes bornes et mêmes codes de refus que les rapports
 * d'analyse d'image (ScanReportParser). Le fichier est non fiable : taille, profondeur et nombre de
 * contrôles bornés, textes tronqués, rien n'est exécuté et aucune adresse n'est lue. Les libellés
 * affichés sont ceux du rapport importé : aucun n'est fourni par le plugin.
 *
 * Formats repris du code officiel des outils, jamais devinés :
 * - Docker Bench for Security 1.6 : fichier « docker-bench-security.log.json », écrit par
 *   functions/output_lib.sh
 *   https://github.com/docker/docker-bench-security/blob/v1.6.1/functions/output_lib.sh
 *   { dockerbenchsecurity, start, tests[{id, desc, results[{id, desc, result, details, items}]}],
 *   checks, score, end } ; result : PASS, WARN (écart), INFO ou NOTE (non évalué) ;
 * - kube-bench 0.17 : « kube-bench --json », cmd/common.go et check/controls.go
 *   https://github.com/aquasecurity/kube-bench/blob/v0.17.0/check/controls.go
 *   { Controls[{id, version, text, node_type, tests[{section, desc, results[{test_number,
 *   test_desc, type, status}]}]}], Totals } ou, avec --nototals, la liste des Controls ; status :
 *   PASS, FAIL, WARN (vérification impossible ou manuelle), INFO (ignoré) ;
 * - Kubescape 4.0 : « kubescape scan --format json », rapport v2 de opa-utils 0.0.322
 *   https://github.com/kubescape/opa-utils/blob/v0.0.322/reporthandling/results/v1/reportsummary/datastructures.go
 *   https://github.com/kubescape/kubescape/blob/v4.0.23/core/pkg/resultshandling/printer/v2/jsonprinter.go
 *   { generationTime, summaryDetails{controls{<id>{controlID, name, statusInfo{status, subStatus},
 *   category}}, frameworks[{name}]}, metadata{scanMetadata{kubescapeVersion}},
 *   results[{resourceID, controls[{controlID, status{status}}]}] } ; status : passed, failed,
 *   skipped (non évalué).
 *
 * @phpstan-type Check array{id: string, title: string, status: string, manual: bool,
 *     resources: list<string>}
 * @phpstan-type Section array{id: string, title: string, checks: list<Check>}
 * @phpstan-type Benchmark array{tool: string, tool_version: string, benchmark: string, scope: string,
 *     scan_date: ?string, sections: list<Section>, passed: int, failed: int, unchecked: int}
 */
final class BenchmarkParser
{
    public const MAX_BYTES = ScanReportParser::MAX_BYTES;
    public const MAX_DEPTH = ScanReportParser::MAX_DEPTH;
    /** Contrôles d'un rapport : les trois outils en comptent quelques centaines au plus. */
    public const MAX_CHECKS = 3000;
    /** Ressources en échec gardées par contrôle (Kubescape). */
    public const MAX_RESOURCES = 10;

    public const TOOL_DOCKER_BENCH = 'docker-bench';
    public const TOOL_KUBE_BENCH = 'kube-bench';
    public const TOOL_KUBESCAPE = 'kubescape';

    public const PASS = 'pass';
    public const FAIL = 'fail';
    /** Non exécuté, manuel ou informatif : ni conforme ni en échec. */
    public const UNCHECKED = 'unchecked';

    /**
     * @return Benchmark
     */
    public static function parse(string $content): array
    {
        if (strlen($content) > self::MAX_BYTES) {
            throw new ScanReportException(ScanReportException::TOO_LARGE);
        }
        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }
        if (trim($content) === '') {
            throw new ScanReportException(ScanReportException::EMPTY);
        }
        try {
            $data = json_decode($content, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new ScanReportException(
                $e->getCode() === JSON_ERROR_DEPTH ? ScanReportException::TOO_DEEP : ScanReportException::INVALID_JSON
            );
        }
        $data = self::arr($data);

        if (isset($data['dockerbenchsecurity'], $data['tests']) && is_array($data['tests'])) {
            $report = self::dockerBench($data);
        } elseif (is_array($data['summaryDetails']['controls'] ?? null)) {
            $report = self::kubescape($data);
        } else {
            $report = self::kubeBench(array_is_list($data) ? $data : self::arr($data['Controls'] ?? null));
        }

        $counts = [self::PASS => 0, self::FAIL => 0, self::UNCHECKED => 0];
        foreach ($report['sections'] as $section) {
            foreach ($section['checks'] as $check) {
                $counts[$check['status']]++;
            }
        }
        $total = array_sum($counts);
        if ($total === 0) {
            throw new ScanReportException(ScanReportException::UNKNOWN_FORMAT);
        }
        if ($total > self::MAX_CHECKS) {
            throw new ScanReportException(ScanReportException::TOO_MANY);
        }

        return $report + [
            'passed'    => $counts[self::PASS],
            'failed'    => $counts[self::FAIL],
            'unchecked' => $counts[self::UNCHECKED],
        ];
    }

    /**
     * Part des contrôles conformes parmi les conformes et les en échec (pour cent, arrondie à
     * l'inférieur), null si aucun contrôle n'est évalué.
     */
    public static function rate(int $passed, int $failed): ?int
    {
        return $passed + $failed > 0 ? (int) floor(100 * $passed / ($passed + $failed)) : null;
    }

    /**
     * Écart avec le rapport précédent, sur les contrôles présents dans les deux.
     *
     * @param list<Section> $previous
     * @param list<Section> $current
     * @return array{new_failures: list<string>, fixed: list<string>} Numéros des contrôles.
     */
    public static function compare(array $previous, array $current): array
    {
        $before = [];
        foreach ($previous as $section) {
            foreach ($section['checks'] as $check) {
                $before[$check['id']] = $check['status'];
            }
        }
        $result = ['new_failures' => [], 'fixed' => []];
        foreach ($current as $section) {
            foreach ($section['checks'] as $check) {
                $old = $before[$check['id']] ?? null;
                if ($old === null) {
                    continue;
                }
                if ($check['status'] === self::FAIL && $old !== self::FAIL) {
                    $result['new_failures'][] = $check['id'];
                } elseif ($check['status'] === self::PASS && $old === self::FAIL) {
                    $result['fixed'][] = $check['id'];
                }
            }
        }

        return $result;
    }

    /**
     * @param array<mixed> $data
     * @return array{tool: string, tool_version: string, benchmark: string, scope: string,
     *     scan_date: ?string, sections: list<Section>}
     */
    private static function dockerBench(array $data): array
    {
        $sections = [];
        foreach ($data['tests'] as $test) {
            $test = self::arr($test);
            $checks = [];
            foreach (self::arr($test['results'] ?? null) as $result) {
                $result = self::arr($result);
                $title = self::str($result['desc'] ?? '', 300);
                // L'outil marque les contrôles à juger par une personne « (Manual) ».
                $manual = str_ends_with($title, '(Manual)');
                $status = match (self::str($result['result'] ?? '', 8)) {
                    'PASS'  => self::PASS,
                    'WARN'  => self::FAIL,
                    default => self::UNCHECKED,
                };
                self::add($checks, self::str($result['id'] ?? '', 64), $title, $manual
                    ? self::UNCHECKED : $status, $manual);
            }
            $sections[] = [
                'id'     => self::str($test['id'] ?? '', 64),
                'title'  => self::str($test['desc'] ?? '', 200),
                'checks' => $checks,
            ];
        }
        $start = $data['start'] ?? null;

        return [
            'tool'         => self::TOOL_DOCKER_BENCH,
            'tool_version' => self::str($data['dockerbenchsecurity'], 32),
            'benchmark'    => '',
            'scope'        => '',
            'scan_date'    => is_int($start) ? self::date('@' . $start) : null,
            'sections'     => $sections,
        ];
    }

    /**
     * @param array<mixed> $controls
     * @return array{tool: string, tool_version: string, benchmark: string, scope: string,
     *     scan_date: ?string, sections: list<Section>}
     */
    private static function kubeBench(array $controls): array
    {
        $sections = [];
        $versions = [];
        $types = [];
        foreach ($controls as $control) {
            $control = self::arr($control);
            if (!is_string($control['node_type'] ?? null) || !is_array($control['tests'] ?? null)) {
                throw new ScanReportException(ScanReportException::UNKNOWN_FORMAT);
            }
            $versions[self::str($control['version'] ?? '', 32)] = true;
            $types[self::str($control['node_type'], 32)] = true;
            foreach ($control['tests'] as $group) {
                $group = self::arr($group);
                $checks = [];
                foreach (self::arr($group['results'] ?? null) as $result) {
                    $result = self::arr($result);
                    $status = match (self::str($result['status'] ?? '', 8)) {
                        'PASS'  => self::PASS,
                        'FAIL'  => self::FAIL,
                        default => self::UNCHECKED,
                    };
                    self::add(
                        $checks,
                        self::str($result['test_number'] ?? '', 64),
                        self::str($result['test_desc'] ?? '', 300),
                        $status,
                        self::str($result['type'] ?? '', 16) === 'manual'
                    );
                }
                $sections[] = [
                    'id'     => self::str($group['section'] ?? '', 64),
                    'title'  => self::str($group['desc'] ?? '', 200),
                    'checks' => $checks,
                ];
            }
        }
        ksort($types);

        return [
            'tool'         => self::TOOL_KUBE_BENCH,
            // La sortie de kube-bench ne donne pas la version de l'outil, seulement celle du référentiel.
            'tool_version' => '',
            'benchmark'    => mb_substr(implode(', ', array_filter(array_keys($versions))), 0, 255),
            // Rôles analysés : un rapport « master » ne se compare pas à un rapport « node ».
            'scope'        => mb_substr(implode(',', array_keys($types)), 0, 128),
            'scan_date'    => null,
            'sections'     => $sections,
        ];
    }

    /**
     * @param array<mixed> $data
     * @return array{tool: string, tool_version: string, benchmark: string, scope: string,
     *     scan_date: ?string, sections: list<Section>}
     */
    private static function kubescape(array $data): array
    {
        $summary = self::arr($data['summaryDetails']);
        $failing = [];
        foreach (self::arr($data['results'] ?? null) as $result) {
            $result = self::arr($result);
            $resource = self::str($result['resourceID'] ?? '', 200);
            foreach (self::arr($result['controls'] ?? null) as $control) {
                $control = self::arr($control);
                $id = self::str($control['controlID'] ?? '', 64);
                $state = self::str(self::arr($control['status'] ?? null)['status'] ?? '', 16);
                if (
                    $resource !== '' && $state === 'failed'
                    && count($failing[$id] ?? []) < self::MAX_RESOURCES
                ) {
                    $failing[$id][] = $resource;
                }
            }
        }
        $categories = [];
        foreach (self::arr($summary['controls']) as $key => $control) {
            $control = self::arr($control);
            $id = self::str($control['controlID'] ?? $key, 64);
            $info = self::arr($control['statusInfo'] ?? null);
            $value = self::str($info['status'] ?? ($control['status'] ?? ''), 16);
            $sub = self::str($info['subStatus'] ?? '', 32);
            $status = match (true) {
                $value === 'failed'                          => self::FAIL,
                // « passed » sans objet à vérifier (irrelevant) : ni conforme ni en échec.
                $value === 'passed' && $sub !== 'irrelevant' => self::PASS,
                default                                      => self::UNCHECKED,
            };
            $category = self::arr($control['category'] ?? null);
            $categoryId = self::str($category['id'] ?? '', 64);
            $categories[$categoryId] ??= [
                'id'     => $categoryId,
                'title'  => self::str($category['name'] ?? '', 200),
                'checks' => [],
            ];
            self::add(
                $categories[$categoryId]['checks'],
                $id,
                self::str($control['name'] ?? '', 300),
                $status,
                $sub === 'manual review' || $sub === 'requires review',
                $status === self::FAIL ? $failing[$id] ?? [] : []
            );
        }
        ksort($categories);
        $frameworks = [];
        foreach (self::arr($summary['frameworks'] ?? null) as $framework) {
            $frameworks[] = self::str(self::arr($framework)['name'] ?? '', 64);
        }
        sort($frameworks);
        $names = implode(', ', array_filter($frameworks));
        $metadata = self::arr(self::arr($data['metadata'] ?? null)['scanMetadata'] ?? null);

        return [
            'tool'         => self::TOOL_KUBESCAPE,
            'tool_version' => self::str($metadata['kubescapeVersion'] ?? '', 32),
            'benchmark'    => mb_substr($names, 0, 255),
            'scope'        => mb_substr($names, 0, 128),
            'scan_date'    => self::date(self::str($data['generationTime'] ?? '', 64)),
            'sections'     => array_values($categories),
        ];
    }

    /**
     * @param list<Check> $checks
     * @param list<string> $resources
     */
    private static function add(
        array &$checks,
        string $id,
        string $title,
        string $status,
        bool $manual,
        array $resources = []
    ): void {
        if ($id === '') {
            return;
        }
        if (count($checks) > self::MAX_CHECKS) {
            throw new ScanReportException(ScanReportException::TOO_MANY);
        }
        $checks[] = [
            'id' => $id, 'title' => $title, 'status' => $status, 'manual' => $manual, 'resources' => $resources,
        ];
    }

    /**
     * Date => « AAAA-MM-JJ HH:MM:SS » (fuseau du serveur), null si absente ou invraisemblable.
     */
    private static function date(string $value): ?string
    {
        if ($value === '') {
            return null;
        }
        try {
            $date = new \DateTimeImmutable($value);
        } catch (\Exception) {
            return null;
        }
        $year = (int) $date->format('Y');
        if ($year < 2000 || $year > 2100) {
            return null;
        }

        return $date->setTimezone(new \DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }

    /**
     * @return array<mixed>
     */
    private static function arr(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }

    /**
     * Texte d'une valeur scalaire, sans caractère de contrôle, tronqué ; '' pour le reste.
     */
    private static function str(mixed $value, int $max): string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return '';
        }
        $value = (string) $value;
        if (!mb_check_encoding($value, 'UTF-8')) {
            return '';
        }
        $value = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value));

        return mb_substr($value, 0, $max);
    }
}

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
use GlpiPlugin\Dockerinventory\Compat\Base\ImageScanBase;
use GlpiPlugin\Dockerinventory\Exploit\ExploitCatalog;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\TrivyOperatorReader;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;
use Session;

/**
 * Analyse d'image importée (#73) : rapport de Trivy, Grype ou Docker Scout déposé par une personne,
 * pour les images qui ne sont pas dans Harbor. Une analyse par entité, image, tag et empreinte : un
 * nouveau dépôt remplace la précédente (historique gardé). Rien n'est lancé sur les plateformes.
 *
 * Rattachement aux services à l'affichage, comme pour Harbor (HarborLinker) : même image, puis
 * empreinte, sinon tag. Droit propre : importer (CREATE) et supprimer (PURGE), en plus de la lecture
 * des services.
 */
class ImageScan extends ImageScanBase
{
    public const RIGHTNAME = 'plugin_dockerinventory_imagescan';

    /** Au-delà, l'analyse est signalée comme trop ancienne. */
    public const STALE_DAYS = 30;

    /** Analyses dont le détail est lu en une requête (kevCounts()). */
    private const FINDINGS_CHUNK = 100;

    public const FILTER_CRITICAL_HIGH = 'critical_high';
    public const FILTER_STALE = 'stale';
    /** Images avec une vulnérabilité du catalogue CISA KEV (#84). */
    public const FILTER_KEV = 'kev';
    public const FILTERS = [self::FILTER_CRITICAL_HIGH, self::FILTER_STALE, self::FILTER_KEV];

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Analyses d’images importées', 'dockerinventory')
            : __('Analyse d’image importée', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-file-search';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return Service::canView() && (bool) Session::haveRight(self::RIGHTNAME, CREATE);
    }

    public static function canUpdate(): bool
    {
        return self::canCreate();
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return Service::canView() && (bool) Session::haveRight(self::RIGHTNAME, PURGE);
    }

    /**
     * @return array<int, string>
     */
    public function getRights($interface = 'central')
    {
        return [
            CREATE => __('Importer une analyse', 'dockerinventory'),
            PURGE  => __('Supprimer une analyse', 'dockerinventory'),
        ];
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_SCANS;
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/imagescan.form.php';
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            ScanReportException::EMPTY          => __('Le fichier est vide.', 'dockerinventory'),
            ScanReportException::TOO_LARGE      => sprintf(
                __('Le fichier dépasse %d Mo.', 'dockerinventory'),
                intdiv(ScanReportParser::MAX_BYTES, 1024 * 1024)
            ),
            ScanReportException::INVALID_JSON   => __('Le fichier n’est pas du JSON valide.', 'dockerinventory'),
            ScanReportException::TOO_DEEP       => __('Le fichier est trop imbriqué pour être lu.', 'dockerinventory'),
            ScanReportException::UNKNOWN_FORMAT => __(
                'Format non reconnu : rapport JSON de Trivy ou de Grype, ou SARIF, attendu.',
                'dockerinventory'
            ),
            ScanReportException::NO_IMAGE       => __(
                'Image analysée inconnue : indiquez-la (nom:tag) dans le formulaire.',
                'dockerinventory'
            ),
            ScanReportException::TOO_MANY       => sprintf(
                __('Le rapport compte plus de %d vulnérabilités.', 'dockerinventory'),
                ScanReportParser::MAX_FINDINGS
            ),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function scannerLabels(): array
    {
        return [
            ScanReportParser::SCANNER_TRIVY => 'Trivy',
            ScanReportParser::SCANNER_GRYPE => 'Grype',
            ScanReportParser::SCANNER_SCOUT => 'Docker Scout',
            ScanReportParser::SCANNER_SARIF => 'SARIF',
            ScanReportParser::SCANNER_TRIVY_OPERATOR => 'Trivy Operator',
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function methodLabels(): array
    {
        return [
            HarborLinker::METHOD_DIGEST    => __('Par empreinte : c’est l’image qui tourne', 'dockerinventory'),
            HarborLinker::METHOD_TAG       => __(
                'Par tag (empreinte déployée inconnue) : probablement l’image qui tourne',
                'dockerinventory'
            ),
            HarborLinker::METHOD_TAG_DIGEST_DIFFERS => __(
                'Par tag : empreinte déployée différente de celle de l’analyse',
                'dockerinventory'
            ),
        ];
    }

    /**
     * Pastille d'une gravité ; « other » : gravité inconnue ou négligeable donnée par l'outil.
     *
     * @return array{label: string, color: string, icon: string, help: string}
     */
    public static function severityInfo(string $severity): array
    {
        if (in_array($severity, ScanReportParser::COUNTED, true)) {
            return HarborArtifact::severityInfo($severity);
        }

        return [
            'label' => __('Gravité inconnue', 'dockerinventory'),
            'color' => 'secondary',
            'icon'  => 'ti ti-help-circle',
            'help'  => __('Gravité inconnue ou négligeable selon l’outil d’analyse.', 'dockerinventory'),
        ];
    }

    /**
     * Importe un rapport dans l'entité active (remplace l'analyse de la même image, tag et empreinte).
     *
     * @return array{ok: bool, message: string, id: int}
     */
    public static function import(string $content, string $filename, string $reference = ''): array
    {
        if (!self::canCreate()) {
            return self::refusal(__('Vous n’avez pas le droit d’importer une analyse.', 'dockerinventory'));
        }
        try {
            $report = ScanReportParser::parse($content, $reference);
        } catch (ScanReportException $e) {
            return self::refusal(self::errorLabels()[$e->reason] ?? __('Fichier refusé.', 'dockerinventory'));
        }
        $entityId = (int) Session::getActiveEntity();
        $key = WudMapper::referenceKey($report['image']);
        // Dépôt d'un fichier : l'analyse n'est plus tenue par une lecture de Trivy Operator (#89).
        $values = self::valuesOf($report, $filename) + ['plugin_dockerinventory_connections_id' => 0];
        $criteria = [
            'entities_id' => $entityId,
            'image_key'   => $key,
            'tag'         => $report['tag'],
            'digest'      => $report['digest'],
        ];
        $scan = new self();
        if ($scan->getFromDBByCrit($criteria)) {
            $ok = $scan->update(['id' => $scan->getID()] + $values);
            $id = $scan->getID();
        } else {
            $id = (int) $scan->add($values + $criteria);
            $ok = $id > 0;
        }
        if ($ok) {
            // Signaux d'exploitation connue des CVE de cette analyse, depuis le cache (#84).
            ExploitSignal::rebuild();
        }

        return $ok
            ? ['ok' => true, 'message' => sprintf(
                __('Analyse importée : %1$s, %2$d vulnérabilités.', 'dockerinventory'),
                $values['name'],
                $report['total']
            ), 'id' => $id]
            : self::refusal(__('L’analyse n’a pas pu être enregistrée.', 'dockerinventory'));
    }

    /**
     * Valeurs enregistrées d'une analyse lue (rapport déposé ou Trivy Operator, #89).
     *
     * @param array<string, mixed> $report Analyse lue par ScanReportParser.
     * @param string $filename Fichier déposé, ou origine de la lecture.
     * @return array<string, mixed>
     */
    public static function valuesOf(array $report, string $filename): array
    {
        return [
            'name'          => $report['image'] . ($report['tag'] !== '' ? ':' . $report['tag'] : ''),
            'image'         => $report['image'],
            'scanner'       => $report['scanner'],
            'tool'          => $report['tool'],
            'tool_version'  => $report['tool_version'],
            'scan_date'     => $report['scan_date'],
            'critical'      => $report['counts']['critical'],
            'high'          => $report['counts']['high'],
            'medium'        => $report['counts']['medium'],
            'low'           => $report['counts']['low'],
            'other'         => $report['counts']['other'],
            'fixable'       => $report['fixable'],
            'total'         => $report['total'],
            'findings'      => (string) json_encode(
                $report['findings'],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
            ),
            'is_truncated'  => $report['truncated'] ? 1 : 0,
            'filename'      => mb_substr(basename(str_replace('\\', '/', $filename)), 0, 255),
            'users_id'      => (int) Session::getLoginUserID(),
        ];
    }

    /**
     * @return array{ok: bool, message: string, id: int}
     */
    private static function refusal(string $message): array
    {
        return ['ok' => false, 'message' => $message, 'id' => 0];
    }

    /**
     * Supprime une analyse visible (entités actives).
     */
    public static function remove(int $id): bool
    {
        $scan = new self();

        if (!self::canPurge() || !$scan->can($id, PURGE) || !$scan->delete(['id' => $id], true)) {
            return false;
        }
        ExploitSignal::rebuild();

        return true;
    }

    /**
     * Sous-page « Analyses importées » : analyses visibles, services rattachés, compteurs.
     *
     * @return array{scans: list<array<string, mixed>>, counts: array<string, int>, coverage: ?int}
     */
    public static function overview(string $filter = ''): array
    {
        $scans = self::scans();
        $services = self::services();
        $linked = self::link($scans, $services);
        $now = (string) $_SESSION['glpi_currenttime'];
        $counts = [
            'scans'         => count($scans),
            'critical_high' => 0,
            'stale'         => 0,
            'services'      => count($services),
            'covered'       => count($linked),
            'kev'           => 0,
        ];
        $byScan = [];
        foreach ($linked as $serviceId => $link) {
            $byScan[$link['scan']][] = $services[$serviceId] + ['method' => $link['method']];
        }
        $rows = [];
        foreach ($scans as $scan) {
            $row = self::present($scan, $now, $byScan[(int) $scan['id']] ?? []);
            if ($row['critical'] + $row['high'] > 0) {
                $counts['critical_high']++;
            }
            if ($row['stale']) {
                $counts['stale']++;
            }
            if ($row['kev'] > 0) {
                $counts['kev']++;
            }
            if (
                ($filter === self::FILTER_CRITICAL_HIGH && $row['critical'] + $row['high'] === 0)
                || ($filter === self::FILTER_STALE && !$row['stale'])
                || ($filter === self::FILTER_KEV && $row['kev'] === 0)
            ) {
                continue;
            }
            $rows[] = $row;
        }
        // Priorité (#84) : exploitée activement (KEV), puis gravité, puis exposition des services.
        usort($rows, static fn (array $a, array $b): int => [
            ...ExploitCatalog::imageKey($a['kev'], HarborMapper::rank($a['severity_code']), $a['exposure_rank']),
            $a['name'],
        ] <=> [
            ...ExploitCatalog::imageKey($b['kev'], HarborMapper::rank($b['severity_code']), $b['exposure_rank']),
            $b['name'],
        ]);

        return [
            'scans'    => $rows,
            'counts'   => $counts,
            'coverage' => $counts['services'] > 0 ? (int) round(100 * $counts['covered'] / $counts['services']) : null,
        ];
    }

    /**
     * Carte « Analyse importée » de l'onglet Versions d'un service, null sans analyse rattachée.
     *
     * @return array<string, mixed>|null
     */
    public static function forService(Service $service): ?array
    {
        if ((string) $service->fields['image'] === '') {
            return null;
        }
        $scans = self::scans();
        $links = self::link($scans, [(int) $service->getID() => $service->fields]);
        $link = $links[(int) $service->getID()] ?? null;
        if ($link === null) {
            return null;
        }
        foreach ($scans as $scan) {
            if ((int) $scan['id'] === $link['scan']) {
                return self::present($scan, (string) $_SESSION['glpi_currenttime'], []) + [
                    'method_label' => self::methodLabels()[$link['method']] ?? '',
                    'page_url'     => self::getPageURL(),
                ];
            }
        }

        return null;
    }

    /**
     * Vulnérabilités par gravité et exploitées activement (KEV, #84) de l'analyse rattachée à chaque
     * service (#85, combinaisons à risque ; #83, score de santé) ; les services sans analyse sont absents.
     *
     * @param array<int, array<string, mixed>> $services Lignes de la table des services, par identifiant.
     * @return array<int, array{critical: int, high: int, medium: int, low: int, total: int, kev: int, date: string}>
     */
    public static function vulnerabilitySignals(array $services): array
    {
        $services = array_filter(
            $services,
            static fn (array $service): bool => (string) ($service['image'] ?? '') !== ''
        );
        if ($services === []) {
            return [];
        }
        $scans = [];
        $columns = [
            'id', 'image_key', 'tag', 'digest', 'critical', 'high', 'medium', 'low', 'total', 'scan_date',
        ];
        foreach (self::scans($columns) as $scan) {
            $scans[(int) $scan['id']] = $scan;
        }
        $links = self::link(array_values($scans), $services);
        $kev = self::kevCounts(array_values(array_unique(array_column($links, 'scan'))));
        $result = [];
        foreach ($links as $serviceId => $link) {
            $scan = $scans[$link['scan']];
            $result[$serviceId] = [
                'critical' => (int) $scan['critical'],
                'high'     => (int) $scan['high'],
                'medium'   => (int) $scan['medium'],
                'low'      => (int) $scan['low'],
                'total'    => (int) $scan['total'],
                'kev'      => $kev[$link['scan']] ?? 0,
                'date'     => (string) ($scan['scan_date'] ?? ''),
            ];
        }

        return $result;
    }

    /**
     * Vulnérabilités critiques et hautes de l'analyse rattachée à chaque service (#86, récapitulatif) ;
     * les services sans analyse sont absents. Seules les analyses visibles dans l'entité donnée servent.
     *
     * @param array<int, array<string, mixed>> $services Lignes de la table des services, par identifiant.
     * @return array<int, array<string, string>> Service => identifiant de la vulnérabilité => gravité.
     */
    public static function severeFindings(array $services, int $entity): array
    {
        global $DB;

        if ($services === []) {
            return [];
        }
        $links = self::link(self::scans(['id', 'image_key', 'tag', 'digest'], $entity), $services);
        $byScan = [];
        foreach (array_chunk(array_values(array_unique(array_column($links, 'scan'))), self::FINDINGS_CHUNK) as $ids) {
            $rows = $DB->request([
                'SELECT' => ['id', 'findings'], 'FROM' => self::getTable(), 'WHERE' => ['id' => $ids],
            ]);
            foreach ($rows as $row) {
                $byScan[(int) $row['id']] = [];
                $findings = json_decode((string) ($row['findings'] ?? '[]'), true);
                foreach (is_array($findings) ? $findings : [] as $finding) {
                    $severity = is_array($finding) ? (string) ($finding['severity'] ?? '') : '';
                    if (in_array($severity, [HarborMapper::SEVERITY_CRITICAL, HarborMapper::SEVERITY_HIGH], true)) {
                        $byScan[(int) $row['id']][(string) ($finding['id'] ?? '')] = $severity;
                    }
                }
            }
        }

        return array_map(static fn (array $link): array => $byScan[$link['scan']] ?? [], $links);
    }

    /**
     * Nombre de vulnérabilités du catalogue KEV par analyse. Le détail des analyses, volumineux, est lu
     * par lots, et seulement si un catalogue est chargé.
     *
     * @param list<int> $scanIds
     * @return array<int, int>
     */
    private static function kevCounts(array $scanIds): array
    {
        global $DB;

        $signals = $scanIds === [] ? [] : ExploitSignal::signals();
        if ($signals === []) {
            return [];
        }
        $counts = [];
        foreach (array_chunk($scanIds, self::FINDINGS_CHUNK) as $ids) {
            $rows = $DB->request([
                'SELECT' => ['id', 'findings'], 'FROM' => self::getTable(), 'WHERE' => ['id' => $ids],
            ]);
            foreach ($rows as $row) {
                $findings = json_decode((string) ($row['findings'] ?? '[]'), true);
                $kev = 0;
                foreach (is_array($findings) ? $findings : [] as $finding) {
                    $id = is_array($finding) ? strtoupper((string) ($finding['id'] ?? '')) : '';
                    $kev += ($signals[$id]['is_kev'] ?? false) ? 1 : 0;
                }
                $counts[(int) $row['id']] = $kev;
            }
        }

        return $counts;
    }

    /**
     * Service => analyse rattachée : même image (clé normalisée), puis empreinte, sinon tag.
     *
     * @param list<array<string, mixed>> $scans
     * @param array<int, array<string, mixed>> $services
     * @return array<int, array{scan: int, method: string}>
     */
    public static function link(array $scans, array $services): array
    {
        $byImage = [];
        foreach ($scans as $scan) {
            $byImage[(string) $scan['image_key']][] = [
                'id'            => (int) $scan['id'],
                'digest'        => (string) $scan['digest'],
                'child_digests' => [],
                'tags'          => (string) $scan['tag'] !== '' ? [(string) $scan['tag']] : [],
            ];
        }
        $links = [];
        foreach ($services as $id => $service) {
            $candidates = $byImage[WudMapper::referenceKey((string) $service['image'])] ?? [];
            if ($candidates === []) {
                continue;
            }
            $match = HarborLinker::match((string) $service['digest'], (string) $service['tag'], $candidates);
            if ($match !== null) {
                $links[(int) $id] = ['scan' => $match['id'], 'method' => $match['method']];
            }
        }

        return $links;
    }

    /**
     * Analyse prête à afficher : compteurs, gravité, ancienneté, vulnérabilités détaillées.
     *
     * @param array<string, mixed> $scan
     * @param list<array<string, mixed>> $services
     * @return array<string, mixed>
     */
    public static function present(array $scan, string $now, array $services): array
    {
        $counts = [];
        foreach (['critical', 'high', 'medium', 'low'] as $key) {
            $counts[$key] = (int) $scan[$key];
        }
        $severity = HarborMapper::severity($counts);
        $date = $scan['scan_date'] !== null ? (string) $scan['scan_date'] : '';
        $age = $date !== '' ? (int) floor((strtotime($now) - strtotime($date)) / DAY_TIMESTAMP) : null;
        $findings = json_decode((string) ($scan['findings'] ?? '[]'), true);
        $rows = self::findings(is_array($findings) ? $findings : []);
        $digest = (string) $scan['digest'];
        $scopes = Exposure::infos()['scopes'];
        $worst = count(ExposureMapper::SCOPES);
        $list = [];
        foreach ($services as $service) {
            $rank = self::exposureRank($service);
            $worst = min($worst, $rank);
            $list[] = [
                'name'     => (string) $service['name'],
                'stack'    => (string) $service['stack_name'],
                'url'      => Service::getFormURLWithID((int) $service['id']),
                'method'   => self::methodLabels()[(string) $service['method']] ?? '',
                'exact'    => $service['method'] === HarborLinker::METHOD_DIGEST,
                'exposure' => $scopes[ExposureMapper::SCOPES[$rank] ?? ''] ?? null,
            ];
        }

        return [
            'id'            => (int) $scan['id'],
            'name'          => (string) $scan['name'],
            'image'         => (string) $scan['image'],
            'tag'           => (string) $scan['tag'],
            'digest'        => $digest,
            'digest_short'  => $digest !== '' ? substr($digest, 0, 19) : '',
            'scanner'       => self::scannerLabels()[(string) $scan['scanner']] ?? (string) $scan['scanner'],
            'tool'          => (string) $scan['tool'],
            'tool_version'  => (string) $scan['tool_version'],
            'scan_date'     => $date,
            'age'           => $age,
            'stale'         => $age === null || $age > self::STALE_DAYS,
            'severity_code' => $severity,
            'severity'      => $severity === HarborMapper::SEVERITY_NONE && (int) $scan['total'] > 0
                ? self::severityInfo(ScanReportParser::OTHER)
                : HarborArtifact::severityInfo($severity),
            'scanned'       => true,
            'counts'        => $counts,
            'critical'      => $counts['critical'],
            'high'          => $counts['high'],
            'other'         => (int) $scan['other'],
            'total'         => (int) $scan['total'],
            'fixable'       => (int) $scan['fixable'],
            'truncated'     => (bool) $scan['is_truncated'],
            'findings'      => $rows,
            'filename'      => (string) $scan['filename'],
            // Lu dans un cluster par Trivy Operator (#89) : nom de la connexion, vide pour un dépôt.
            'cluster'       => self::clusterName((int) ($scan['plugin_dockerinventory_connections_id'] ?? 0)),
            'date_mod'      => (string) ($scan['date_mod'] ?? ''),
            'services'      => $list,
            'kev'           => count(array_filter(array_column($rows, 'kev'))),
            'ransomware'    => count(array_filter(array_column($rows, 'ransomware'))),
            'epss_high'     => count(array_filter(array_column($rows, 'epss_high'))),
            'exposure_rank' => $worst,
        ];
    }

    /**
     * Connexions Kubernetes des entités actives avec leur dernière lecture des rapports de Trivy
     * Operator (#89) : état, message, compteurs des autres rapports, listes refusées.
     *
     * @return list<array<string, mixed>>
     */
    public static function trivyClusters(): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'name', 'is_active', 'k8s_trivy_operator', 'last_trivy_date', 'last_trivy_status',
                    'last_trivy_report',
                ],
                'FROM'   => Connection::getTable(),
                'WHERE'  => ['type' => Connection::TYPE_KUBERNETES]
                    + (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true),
                'ORDER'  => 'name',
            ]) as $row
        ) {
            $status = (int) ($row['last_trivy_status'] ?? 0);
            $report = json_decode((string) ($row['last_trivy_report'] ?? ''), true);
            $report = is_array($report) ? $report : null;
            $rows[] = [
                'id'           => (int) $row['id'],
                'name'         => (string) $row['name'],
                'is_active'    => (bool) $row['is_active'],
                'automatic'    => (bool) $row['k8s_trivy_operator'],
                'date'         => (string) ($row['last_trivy_date'] ?? ''),
                'status'       => $status,
                'status_label' => Connection::statusLabel($status),
                'status_color' => Connection::statusColor($status),
                'message'      => $report !== null ? Connection::trivyMessage($report) : '',
                'audits'       => is_array($report['audits'] ?? null) ? $report['audits'] : [],
                'forbidden'    => TrivyOperatorReader::forbidden($report),
            ];
        }

        return $rows;
    }

    /**
     * Rapports de configuration, de secrets et de droits de Trivy Operator (#89) : libellé et icône.
     *
     * @return array<string, array{label: string, icon: string, help: string}>
     */
    public static function auditInfos(): array
    {
        return [
            'configauditreports'    => [
                'label' => __('Configuration des charges', 'dockerinventory'),
                'icon'  => 'ti ti-settings-exclamation',
                'help'  => __(
                    'Contrôles ConfigAuditReport (privilèges, système de fichiers, réseau de l’hôte).',
                    'dockerinventory'
                ),
            ],
            'exposedsecretreports'  => [
                'label' => __('Secrets dans les images', 'dockerinventory'),
                'icon'  => 'ti ti-key',
                'help'  => __(
                    'Secrets trouvés dans les images (ExposedSecretReport) ; leur contenu n’est jamais lu.',
                    'dockerinventory'
                ),
            ],
            'rbacassessmentreports' => [
                'label' => __('Droits des rôles', 'dockerinventory'),
                'icon'  => 'ti ti-lock-access',
                'help'  => __('Contrôles RbacAssessmentReport des rôles du cluster.', 'dockerinventory'),
            ],
        ];
    }

    /**
     * Nom de la connexion Kubernetes d'une analyse lue par Trivy Operator (#89), '' pour un dépôt.
     */
    public static function clusterName(int $connectionId): string
    {
        static $names = [];

        if ($connectionId <= 0) {
            return '';
        }
        if (!isset($names[$connectionId])) {
            $connection = new Connection();
            $names[$connectionId] = $connection->getFromDB($connectionId) ? (string) $connection->fields['name'] : '';
        }

        return $names[$connectionId];
    }

    /**
     * Vulnérabilités détaillées avec leurs signaux d'exploitation connue (#84) : exploitée activement
     * d'abord, puis gravité, puis probabilité d'exploitation (EPSS).
     *
     * @param array<mixed> $findings
     * @return list<array<string, mixed>>
     */
    public static function findings(array $findings): array
    {
        $signals = ExploitSignal::signals();
        $threshold = ExploitSignal::settings()['threshold'] / 100;
        $rows = [];
        foreach ($findings as $finding) {
            if (!is_array($finding) || !isset($finding['id'], $finding['severity'])) {
                continue;
            }
            $id = (string) $finding['id'];
            $signal = $signals[strtoupper($id)] ?? null;
            $epss = $signal['epss'] ?? null;
            $rows[] = [
                'id'         => $id,
                'severity'   => self::severityInfo((string) $finding['severity']),
                'rank'       => HarborMapper::rank((string) $finding['severity']),
                'package'    => (string) ($finding['package'] ?? ''),
                'installed'  => (string) ($finding['installed'] ?? ''),
                'fixed'      => (string) ($finding['fixed'] ?? ''),
                // Score CVSS et sa version (#92), donnés par les rapports de Harbor seulement.
                'cvss'       => is_array($finding['cvss'] ?? null) ? $finding['cvss'] : null,
                'kev'        => $signal !== null && $signal['is_kev'],
                'kev_name'   => $signal['kev_name'] ?? '',
                'kev_due'    => $signal['kev_due_date'] ?? '',
                'ransomware' => $signal !== null && $signal['ransomware'],
                'epss_raw'   => $epss,
                'epss'       => $epss !== null ? round($epss * 100, 1) : null,
                'epss_high'  => $epss !== null && $epss >= $threshold,
            ];
        }
        usort($rows, static fn (array $a, array $b): int
            => ExploitCatalog::findingKey($a['kev'], $a['rank'], $a['epss_raw'])
            <=> ExploitCatalog::findingKey($b['kev'], $b['rank'], $b['epss_raw']));

        return $rows;
    }

    /**
     * Rang de l'exposition la plus large d'un service (0 : Internet, voir ExposureMapper::SCOPES) ;
     * nombre de portées s'il n'est pas exposé.
     *
     * @param array<string, mixed> $service
     */
    public static function exposureRank(array $service): int
    {
        $rank = count(ExposureMapper::SCOPES);
        if (!isset($service['ports']) && !isset($service['routes'])) {
            return $rank;
        }
        foreach (Exposure::exposuresOf($service) as $exposure) {
            $index = array_search($exposure['scope'], ExposureMapper::SCOPES, true);
            if ($index !== false) {
                $rank = min($rank, (int) $index);
            }
        }

        return $rank;
    }

    /**
     * Analyses des entités actives, ou visibles dans l'entité donnée.
     *
     * @param list<string> $columns Colonnes lues ; vide : toutes.
     * @return list<array<string, mixed>>
     */
    private static function scans(array $columns = [], ?int $entity = null): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request(($columns === [] ? [] : ['SELECT' => $columns]) + [
                'FROM'  => self::getTable(),
                'WHERE' => (new DbUtils())->getEntitiesRestrictCriteria(self::getTable(), '', $entity ?? '', true),
                'ORDER' => ['name'],
            ]) as $row
        ) {
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * Services actifs avec une image, dans les entités actives, par identifiant.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function services(): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'name', 'stack_name', 'image', 'tag', 'digest', 'kind', 'ports', 'routes'],
                'FROM'   => Service::getTable(),
                'WHERE'  => ['is_retired' => 0, ['NOT' => ['image' => '']]]
                    + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true),
                'ORDER'  => ['stack_name', 'name'],
            ]) as $row
        ) {
            $rows[(int) $row['id']] = $row;
        }

        return $rows;
    }
}

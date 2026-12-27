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

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;

/**
 * Lecture des rapports de Trivy Operator d'un cluster Kubernetes (#89), sur clic depuis Parc >
 * Inventaire Docker > Analyses importées, ou à chaque import automatique si la connexion le demande.
 * Lecture seule (GET) des ressources du groupe aquasecurity.github.io/v1alpha1
 * (https://aquasecurity.github.io/trivy-operator/latest/docs/crds/) ; rien n'est lancé ni modifié
 * dans le cluster. Aucun réglage d'accès en plus : la connexion Kubernetes existante sert, avec la
 * règle de lecture des rapports indiquée dans le guide.
 *
 * - VulnerabilityReport : une analyse importée par image, tag et empreinte (la plus récente si
 *   plusieurs charges utilisent la même image), dans l'entité de la connexion, comme un rapport
 *   déposé (ImageScan) ; les analyses de la connexion dont l'image n'a plus de rapport sont
 *   supprimées, seulement si la liste a été lue en entier.
 * - ConfigAuditReport, ExposedSecretReport et RbacAssessmentReport : compteurs par gravité (champ
 *   report.summary) et ressources les plus touchées, gardés dans le compte rendu de la connexion.
 *   Le contenu des secrets trouvés (report.secrets[].match) n'est jamais lu ni gardé.
 *
 * Compte rendu enregistré sur la connexion (last_trivy_date, last_trivy_status, last_trivy_report).
 *
 * @phpstan-type Audit array{reports: int, critical: int, high: int, medium: int, low: int,
 *     top: list<array{namespace: string, kind: string, name: string, critical: int, high: int}>}
 * @phpstan-type TrivyReport array{status: int, requests: int,
 *     counts: array{reports: int, images: int, critical: int, high: int, removed: int, skipped: int},
 *     audits: array<string, Audit>,
 *     errors: list<array{endpoint: string, code: string}>, warnings: list<array{endpoint: string, code: string}>}
 */
final class TrivyOperatorReader
{
    /** Ressource absente du cluster (404) : Trivy Operator n'y est pas installé. */
    public const ERROR_NOT_INSTALLED = 'trivy_not_installed';

    /** Rapport illisible (image inconnue, trop de vulnérabilités) : ignoré. */
    public const WARNING_SKIPPED = 'trivy_skipped';

    /** Rapports de configuration, de secrets et de droits : compteurs seulement. */
    public const AUDITS = ['configauditreports', 'exposedsecretreports', 'rbacassessmentreports'];

    /** Ressources les plus touchées gardées par type de rapport. */
    public const TOP = 10;

    /** @var \Closure(Connection): KubernetesClient */
    private \Closure $clientFactory;

    private bool $rateLimited = false;

    /**
     * @param (\Closure(Connection): KubernetesClient)|null $clientFactory
     */
    public function __construct(?\Closure $clientFactory = null)
    {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): KubernetesClient
            => $connection->getKubernetesClient();
    }

    /**
     * Compte rendu vide.
     *
     * @return TrivyReport
     */
    public static function emptyReport(): array
    {
        $audits = [];
        foreach (self::AUDITS as $resource) {
            $audits[$resource] = ['reports' => 0, 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'top' => []];
        }

        return [
            'status'   => Connection::STATUS_OK,
            'requests' => 0,
            'counts'   => [
                'reports' => 0, 'images' => 0, 'critical' => 0, 'high' => 0, 'removed' => 0, 'skipped' => 0,
            ],
            'audits'   => $audits,
            'errors'   => [],
            'warnings' => [],
        ];
    }

    /**
     * @return TrivyReport
     */
    public function read(Connection $connection): array
    {
        global $DB;

        $this->rateLimited = false;
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        $report = self::emptyReport();
        $client = ($this->clientFactory)($connection);

        $vulnerabilities = $this->list($client, 'vulnerabilityreports', $report, true);
        if ($vulnerabilities !== null) {
            $scans = self::scans($vulnerabilities['items'], $report);
            $this->store($connection, $scans, $vulnerabilities['complete'], $report);
        }
        foreach (self::AUDITS as $resource) {
            $page = $this->list($client, $resource, $report, false);
            if ($page !== null) {
                $report['audits'][$resource] = self::audit($page['items']);
            }
        }
        $report['requests'] = $client->requests();
        if ($vulnerabilities === null) {
            $report['status'] = Connection::STATUS_ERROR;
        } elseif ($report['errors'] !== []) {
            $report['status'] = Connection::STATUS_PARTIAL;
        } elseif ($report['warnings'] !== []) {
            $report['status'] = Connection::STATUS_WARNING;
        }

        $DB->update(Connection::getTable(), [
            'last_trivy_date'   => $now,
            'last_trivy_status' => $report['status'],
            'last_trivy_report' => (string) json_encode($report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ], ['id' => (int) $connection->getID()]);
        $connection->getFromDB((int) $connection->getID());

        return $report;
    }

    /**
     * Rapports de vulnérabilités => une analyse par image, tag et empreinte (la plus récente).
     *
     * @param list<array<string, mixed>> $items
     * @param TrivyReport $report
     * @return array<string, array<string, mixed>> Clé « image\0tag\0empreinte » => analyse (ScanReportParser).
     */
    public static function scans(array $items, array &$report): array
    {
        $scans = [];
        foreach ($items as $item) {
            $report['counts']['reports']++;
            try {
                $scan = ScanReportParser::trivyOperator($item);
            } catch (ScanReportException) {
                $report['counts']['skipped']++;
                continue;
            }
            $key = WudMapper::referenceKey($scan['image']) . "\0" . $scan['tag'] . "\0" . $scan['digest'];
            $previous = $scans[$key] ?? null;
            if ($previous === null || (string) $scan['scan_date'] > (string) $previous['scan_date']) {
                $scans[$key] = $scan;
            }
        }
        if ($report['counts']['skipped'] > 0) {
            $report['warnings'][] = ['endpoint' => 'vulnerabilityreports', 'code' => self::WARNING_SKIPPED];
        }
        foreach ($scans as $scan) {
            $report['counts']['images']++;
            $report['counts']['critical'] += $scan['counts']['critical'] > 0 ? 1 : 0;
            $report['counts']['high'] += $scan['counts']['high'] > 0 ? 1 : 0;
        }

        return $scans;
    }

    /**
     * Compteurs d'une liste de rapports de configuration, de secrets ou de droits (report.summary),
     * et ressources les plus touchées (critiques, puis hautes). Ni les contrôles ni les secrets ne
     * sont gardés.
     *
     * @param list<array<string, mixed>> $items
     * @return Audit
     */
    public static function audit(array $items): array
    {
        $audit = ['reports' => 0, 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'top' => []];
        $top = [];
        foreach ($items as $item) {
            $metadata = is_array($item['metadata'] ?? null) ? $item['metadata'] : [];
            $data = is_array($item['report'] ?? null) ? $item['report'] : [];
            $summary = is_array($data['summary'] ?? null) ? $data['summary'] : [];
            $counts = [];
            foreach (['critical', 'high', 'medium', 'low'] as $severity) {
                $counts[$severity] = ScanReportParser::count($summary[$severity . 'Count'] ?? 0);
                $audit[$severity] += $counts[$severity];
            }
            $audit['reports']++;
            if ($counts['critical'] + $counts['high'] === 0) {
                continue;
            }
            $labels = is_array($metadata['labels'] ?? null) ? $metadata['labels'] : [];
            $annotations = is_array($metadata['annotations'] ?? null) ? $metadata['annotations'] : [];
            // Nom de la ressource : étiquette, sinon annotation (RbacAssessmentReport), sinon nom du rapport.
            $name = $labels['trivy-operator.resource.name'] ?? $annotations['trivy-operator.resource.name']
                ?? $metadata['name'] ?? '';
            $top[] = [
                'namespace' => self::text(
                    $labels['trivy-operator.resource.namespace'] ?? ($metadata['namespace'] ?? '')
                ),
                'kind'      => self::text($labels['trivy-operator.resource.kind'] ?? ''),
                'name'      => self::text($name),
                'critical'  => $counts['critical'],
                'high'      => $counts['high'],
            ];
        }
        usort($top, static fn (array $a, array $b): int => [$b['critical'], $b['high'], $a['namespace'], $a['name']]
            <=> [$a['critical'], $a['high'], $b['namespace'], $b['name']]);
        $audit['top'] = array_slice($top, 0, self::TOP);

        return $audit;
    }

    /**
     * Ressources dont la lecture a été refusée au compte du plugin (403), d'après un compte rendu.
     *
     * @param array<string, mixed>|null $report
     * @return list<string>
     */
    public static function forbidden(?array $report): array
    {
        $forbidden = [];
        $entries = array_merge(
            is_array($report['warnings'] ?? null) ? $report['warnings'] : [],
            is_array($report['errors'] ?? null) ? $report['errors'] : []
        );
        foreach ($entries as $entry) {
            $code = is_array($entry) ? (string) ($entry['code'] ?? '') : '';
            $endpoint = is_array($entry) ? (string) ($entry['endpoint'] ?? '') : '';
            $denied = in_array($code, [KubernetesImporter::WARNING_FORBIDDEN, KubernetesException::FORBIDDEN], true);
            $known = isset(KubernetesClient::TRIVY_RESOURCES[$endpoint]);
            if ($denied && $known && !in_array($endpoint, $forbidden, true)) {
                $forbidden[] = $endpoint;
            }
        }

        return $forbidden;
    }

    /**
     * Liste d'une ressource, ou null si elle n'a pas pu être lue. Pour les vulnérabilités ($main),
     * un refus ou une absence est une erreur ; pour les autres rapports, un avertissement.
     *
     * @param key-of<KubernetesClient::TRIVY_RESOURCES> $resource
     * @param TrivyReport $report
     * @return array{items: list<array<string, mixed>>, complete: bool}|null
     */
    private function list(KubernetesClient $client, string $resource, array &$report, bool $main): ?array
    {
        if ($this->rateLimited) {
            return null;
        }
        try {
            $page = $client->list($resource);
        } catch (KubernetesException $e) {
            $notInstalled = $e->getMessage() === KubernetesException::NOT_FOUND;
            $forbidden = $e->getMessage() === KubernetesException::FORBIDDEN;
            if ($main || (!$notInstalled && !$forbidden)) {
                $code = $notInstalled ? self::ERROR_NOT_INSTALLED : $e->getMessage();
                $report['errors'][] = ['endpoint' => $resource, 'code' => $code];
            } else {
                // Autres rapports : absents (ressource non installée) ou refusés, la lecture continue.
                $code = $notInstalled ? self::ERROR_NOT_INSTALLED : KubernetesImporter::WARNING_FORBIDDEN;
                $report['warnings'][] = ['endpoint' => $resource, 'code' => $code];
            }
            $this->rateLimited = $e->getMessage() === KubernetesException::RATE_LIMITED;

            return null;
        }
        if (!$page['complete']) {
            $report['warnings'][] = ['endpoint' => $resource, 'code' => KubernetesImporter::WARNING_INCOMPLETE];
        }

        return $page;
    }

    /**
     * Enregistre les analyses dans l'entité de la connexion ; supprime celles de la connexion dont
     * l'image n'a plus de rapport (liste lue en entier seulement).
     *
     * @param array<string, array<string, mixed>> $scans
     * @param TrivyReport $report
     */
    private function store(Connection $connection, array $scans, bool $complete, array &$report): void
    {
        global $DB;

        $connectionId = (int) $connection->getID();
        $entityId = (int) ($connection->fields['entities_id'] ?? 0);
        $seen = [];
        foreach ($scans as $data) {
            $criteria = [
                'entities_id' => $entityId,
                'image_key'   => WudMapper::referenceKey((string) $data['image']),
                'tag'         => (string) $data['tag'],
                'digest'      => (string) $data['digest'],
            ];
            $values = ImageScan::valuesOf($data, '') + [
                'is_recursive'                          => (int) ($connection->fields['is_recursive'] ?? 0),
                'plugin_dockerinventory_connections_id' => $connectionId,
            ];
            $scan = new ImageScan();
            if ($scan->getFromDBByCrit($criteria)) {
                $scan->update(['id' => $scan->getID()] + $values);
                $seen[] = (int) $scan->getID();
            } else {
                $id = (int) $scan->add($values + $criteria);
                if ($id > 0) {
                    $seen[] = $id;
                }
            }
        }
        if ($complete) {
            $where = ['plugin_dockerinventory_connections_id' => $connectionId];
            if ($seen !== []) {
                $where[] = ['NOT' => ['id' => $seen]];
            }
            foreach ($DB->request(['SELECT' => ['id'], 'FROM' => ImageScan::getTable(), 'WHERE' => $where]) as $row) {
                if ((new ImageScan())->delete(['id' => (int) $row['id']], true)) {
                    $report['counts']['removed']++;
                }
            }
        }
        // Signaux d'exploitation connue des CVE de ces analyses, depuis le cache (#84).
        ExploitSignal::rebuild();
    }

    private static function text(mixed $value): string
    {
        if (!is_string($value) || !mb_check_encoding($value, 'UTF-8')) {
            return '';
        }

        return mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value)), 0, 255);
    }
}

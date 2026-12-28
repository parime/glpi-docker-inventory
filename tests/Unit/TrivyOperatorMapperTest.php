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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Kubernetes\TrivyOperatorReader;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\TestCase;

/**
 * Rapports de Trivy Operator (#89), sans base : lecture d'un VulnerabilityReport, une analyse par
 * image (la plus récente), compteurs des autres rapports, jamais le contenu d'un secret, pages de
 * l'API plus petites. Données de tests/mock-kubernetes/fixture.json, bâties sur la documentation
 * (https://aquasecurity.github.io/trivy-operator/latest/docs/crds/).
 */
final class TrivyOperatorMapperTest extends TestCase
{
    /**
     * @return list<array<string, mixed>>
     */
    private static function items(string $resource): array
    {
        $items = KubernetesFixture::load()[$resource] ?? [];

        return is_array($items) ? array_values($items) : [];
    }

    public function testVulnerabilityReportIsReadLikeAnImportedScan(): void
    {
        $scan = ScanReportParser::trivyOperator(self::items('vulnerabilityreports')[0]);

        $this->assertSame(ScanReportParser::SCANNER_TRIVY_OPERATOR, $scan['scanner']);
        $this->assertSame('Trivy', $scan['tool']);
        $this->assertSame('0.69.3', $scan['tool_version']);
        $this->assertSame('registre.exemple.test/boutique/vitrine', $scan['image']);
        $this->assertSame('2.4.1', $scan['tag']);
        $this->assertSame('sha256:' . str_repeat('b', 64), $scan['digest']);
        $this->assertNotNull($scan['scan_date']);
        $this->assertSame(['critical' => 1, 'high' => 1, 'medium' => 0, 'low' => 1, 'other' => 0], $scan['counts']);
        $this->assertSame(3, $scan['total']);
        $this->assertSame(2, $scan['fixable']);
        $this->assertSame('CVE-2099-1001', $scan['findings'][0]['id']);
        $this->assertSame('libfictive', $scan['findings'][0]['package']);
        $this->assertSame('1.0.4', $scan['findings'][0]['fixed']);
    }

    public function testDockerHubImageAndSummaryWithoutDetails(): void
    {
        $scan = ScanReportParser::trivyOperator(self::items('vulnerabilityreports')[2]);

        // Même forme que l'image d'un service : « redis », pas « index.docker.io/library/redis ».
        $this->assertSame('redis', $scan['image']);
        $this->assertSame('7.4.1', $scan['tag']);
        $this->assertSame('', $scan['digest']);
        // Sans liste détaillée : compteurs du résumé ; date de création faute d'updateTimestamp.
        $this->assertSame(['critical' => 0, 'high' => 2, 'medium' => 1, 'low' => 0, 'other' => 3], $scan['counts']);
        $this->assertSame(6, $scan['total']);
        $this->assertSame([], $scan['findings']);
        $this->assertNotNull($scan['scan_date']);
    }

    public function testReportWithoutImageIsRefused(): void
    {
        $this->expectException(ScanReportException::class);
        ScanReportParser::trivyOperator(self::items('vulnerabilityreports')[3]);
    }

    public function testHostileValuesAreBounded(): void
    {
        $scan = ScanReportParser::trivyOperator([
            'report' => [
                'artifact' => [
                    'repository' => 'boutique/vitrine', 'tag' => "1.0\0<script>", 'digest' => 'pas-une-empreinte',
                ],
                'registry' => ['server' => 'registre.exemple.test'],
                'scanner'  => ['name' => ['tableau'], 'version' => str_repeat('9', 100)],
                'summary'  => ['criticalCount' => -4, 'highCount' => '7'],
                'vulnerabilities' => [['vulnerabilityID' => '', 'severity' => 'CRITICAL'], 'texte'],
            ],
        ]);

        $this->assertSame('registre.exemple.test/boutique/vitrine', $scan['image']);
        $this->assertSame('', $scan['tag']);
        $this->assertSame('', $scan['digest']);
        $this->assertSame('Trivy', $scan['tool']);
        $this->assertSame(32, strlen($scan['tool_version']));
        $this->assertSame(0, $scan['total']);
    }

    public function testOneScanPerImageKeepsTheMostRecentReport(): void
    {
        $report = TrivyOperatorReader::emptyReport();
        $scans = TrivyOperatorReader::scans(self::items('vulnerabilityreports'), $report);

        $this->assertCount(2, $scans);
        $this->assertSame(4, $report['counts']['reports']);
        $this->assertSame(2, $report['counts']['images']);
        $this->assertSame(1, $report['counts']['skipped']);
        $this->assertSame(1, $report['counts']['critical']);
        $this->assertSame(2, $report['counts']['high']);
        $this->assertSame(
            [['endpoint' => 'vulnerabilityreports', 'code' => TrivyOperatorReader::WARNING_SKIPPED]],
            $report['warnings']
        );
        $vitrine = array_values(array_filter(
            $scans,
            static fn (array $scan): bool => $scan['image'] === 'registre.exemple.test/boutique/vitrine'
        ));
        // Deux rapports de la même image (deux ReplicaSet) : le plus récent est gardé.
        $this->assertSame('0.69.3', $vitrine[0]['tool_version']);
        $this->assertSame(3, $vitrine[0]['total']);
    }

    public function testAuditCountsAndMostAffectedResources(): void
    {
        $config = TrivyOperatorReader::audit(self::items('configauditreports'));
        $this->assertSame(2, $config['reports']);
        $this->assertSame([1, 2, 4, 6], [$config['critical'], $config['high'], $config['medium'], $config['low']]);
        $this->assertSame([[
            'namespace' => 'supervision', 'kind' => 'DaemonSet', 'name' => 'collecteur', 'critical' => 1, 'high' => 2,
        ]], $config['top']);

        // RbacAssessmentReport : nom de la ressource dans l'annotation.
        $rbac = TrivyOperatorReader::audit(self::items('rbacassessmentreports'));
        $this->assertSame('lecture-totale', $rbac['top'][0]['name']);
        $this->assertSame('Role', $rbac['top'][0]['kind']);
    }

    public function testSecretContentIsNeverKept(): void
    {
        $secrets = TrivyOperatorReader::audit(self::items('exposedsecretreports'));

        $this->assertSame(1, $secrets['reports']);
        $this->assertSame(1, $secrets['high']);
        $this->assertStringNotContainsString('VALEUR-FICTIVE', (string) json_encode($secrets));
    }

    public function testForbiddenListsAreNamed(): void
    {
        $report = [
            'errors'   => [['endpoint' => 'vulnerabilityreports', 'code' => KubernetesException::FORBIDDEN]],
            'warnings' => [
                ['endpoint' => 'exposedsecretreports', 'code' => KubernetesImporter::WARNING_FORBIDDEN],
                ['endpoint' => 'configauditreports', 'code' => TrivyOperatorReader::ERROR_NOT_INSTALLED],
                ['endpoint' => 'pods', 'code' => KubernetesImporter::WARNING_FORBIDDEN],
            ],
        ];

        $this->assertSame(['exposedsecretreports', 'vulnerabilityreports'], TrivyOperatorReader::forbidden($report));
        $this->assertSame([], TrivyOperatorReader::forbidden(null));
    }

    public function testReportsAreListedBySmallerPages(): void
    {
        $queries = [];
        $client = new KubernetesClient(
            'https://kubernetes.exemple.test:6443',
            KubernetesFixture::TOKEN,
            '',
            static function (string $url, array $query) use (&$queries): string {
                $queries[(string) parse_url($url, PHP_URL_PATH)] = $query;

                return '{"items": [], "metadata": {}}';
            }
        );
        $client->list('vulnerabilityreports');
        $client->list('pods');

        $this->assertSame(
            KubernetesClient::TRIVY_PAGE_SIZE,
            $queries[KubernetesClient::TRIVY_RESOURCES['vulnerabilityreports']]['limit']
        );
        $this->assertSame(KubernetesClient::PAGE_SIZE, $queries['/api/v1/pods']['limit']);
    }
}

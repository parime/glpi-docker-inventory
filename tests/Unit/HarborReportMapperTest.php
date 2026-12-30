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

use GlpiPlugin\Dockerinventory\Harbor\HarborClient;
use GlpiPlugin\Dockerinventory\Harbor\HarborReportMapper;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Tests\HarborFixture;
use PHPUnit\Framework\TestCase;

/**
 * Rapport détaillé des vulnérabilités de Harbor (#92) : version corrigée, score CVSS et sa version.
 */
final class HarborReportMapperTest extends TestCase
{
    /**
     * @param array<string, mixed> $values
     * @return array{version: string, score: float, source: string}|null
     */
    private static function cvss(array $values): ?array
    {
        $report = HarborReportMapper::report(['mime' => ['vulnerabilities' => [['id' => 'CVE-2026-1'] + $values]]]);

        return $report['findings'][0]['cvss'] ?? null;
    }

    public function testFixtureReport(): void
    {
        $client = new HarborClient(
            'https://harbor.exemple.test',
            '',
            '',
            HarborFixture::transport(HarborFixture::load(), [], $log)
        );
        $digest = 'sha256:' . str_repeat('d', 64);
        $report = HarborReportMapper::report($client->vulnerabilities('outils', 'wiki', $digest));

        $this->assertNotNull($report);
        $this->assertSame([
            '/api/v2.0/projects/outils/repositories/wiki/artifacts/' . rawurlencode($digest)
            . '/additions/vulnerabilities',
        ], $log);
        $this->assertCount(18, $report['findings']);
        $this->assertFalse($report['truncated']);
        $this->assertSame(9.3, $report['cvss4']);
        $this->assertSame([
            'id'        => 'CVE-2026-90001',
            'severity'  => 'critical',
            'package'   => 'openssl',
            'installed' => '3.0.11-1',
            'fixed'     => '3.0.15-1',
            'cvss'      => ['version' => '4.0', 'score' => 9.3, 'source' => 'ghsa'],
        ], $report['findings'][0]);
        $fixed = array_filter(array_column($report['findings'], 'fixed'));
        $this->assertCount(6, $fixed, 'autant que « fixable » dans le résumé');
    }

    public function testCvssVersionIsAlwaysTheOneGiven(): void
    {
        // v3 seul : jamais présenté comme un score v4.
        $v3 = ['preferred_cvss' => ['score_v3' => 9.8, 'vector_v3' => 'CVSS:3.1/AV:N/AC:L', 'score_v2' => 7.5]];
        $this->assertSame(['version' => '3.1', 'score' => 9.8, 'source' => ''], self::cvss($v3));
        $report = HarborReportMapper::report(['m' => ['vulnerabilities' => [['id' => 'CVE-2026-1'] + $v3]]]);
        $this->assertNotNull($report);
        $this->assertNull($report['cvss4']);

        $this->assertSame(
            ['version' => '3', 'score' => 5.0, 'source' => ''],
            self::cvss(['preferred_cvss' => ['score_v3' => '5']])
        );
        $this->assertSame(
            ['version' => '2', 'score' => 7.5, 'source' => ''],
            self::cvss(['preferred_cvss' => ['score_v3' => 0, 'score_v2' => 7.5, 'vector_v2' => 'AV:N/AC:L']])
        );
        // v4 fourni : prioritaire, le plus haut des sources ; vecteur d'une autre version ignoré.
        $this->assertSame(
            ['version' => '4.0', 'score' => 8.8, 'source' => 'redhat'],
            self::cvss($v3 + ['vendor_attributes' => ['CVSS' => [
                'nvd'    => ['V40Score' => 6.9, 'V3Score' => 9.8],
                'redhat' => ['V40Score' => 8.8, 'V40Vector' => 'CVSS:3.1/AV:N'],
            ]]])
        );
    }

    public function testUnusableScoresAreIgnored(): void
    {
        $this->assertNull(self::cvss([]));
        $this->assertNull(self::cvss(['preferred_cvss' => ['score_v3' => 42, 'score_v2' => 'haut']]));
        $this->assertNull(self::cvss(['vendor_attributes' => ['CVSS' => ['nvd' => ['V40Score' => 0], 'x' => 'y']]]));
        $this->assertNull(self::cvss(['vendor_attributes' => 'texte']));
    }

    public function testReportsWithoutListDuplicatesAndLimit(): void
    {
        $this->assertNull(HarborReportMapper::report([]));
        $this->assertNull(HarborReportMapper::report(['mime' => ['severity' => 'High']]));
        $this->assertSame(
            ['findings' => [], 'truncated' => false, 'cvss4' => null],
            HarborReportMapper::report(['mime' => ['vulnerabilities' => null]])
        );

        $items = [['package' => 'sans identifiant'], 'texte'];
        for ($i = 0; $i <= ScanReportParser::MAX_STORED; $i++) {
            $items[] = ['id' => 'CVE-2026-' . $i, 'package' => 'p', 'version' => '1', 'severity' => 'Low'];
        }
        // Même identifiant, paquet et version : compté une fois, comme dans Harbor.
        $items[] = ['id' => 'CVE-2026-7', 'package' => 'p', 'version' => '1', 'severity' => 'Critical'];
        $report = HarborReportMapper::report(['mime' => ['vulnerabilities' => $items]]);
        $this->assertNotNull($report);
        $this->assertCount(ScanReportParser::MAX_STORED, $report['findings']);
        $this->assertTrue($report['truncated']);
        $this->assertSame('CVE-2026-7', $report['findings'][0]['id'], 'les plus graves d’abord');
    }
}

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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Benchmark\BenchmarkParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Sorties JSON de Docker Bench for Security, kube-bench et Kubescape (#75) : états, rapports
 * tronqués, d'un autre format ou hostiles. Données fictives.
 */
final class BenchmarkParserTest extends TestCase
{
    private static function fixture(string $name): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/scans/' . $name);
    }

    /**
     * @param array{sections: list<array{checks: list<array{id: string, status: string}>}>} $report
     * @return array<string, string>
     */
    private static function statuses(array $report): array
    {
        $statuses = [];
        foreach ($report['sections'] as $section) {
            $statuses += array_column($section['checks'], 'status', 'id');
        }

        return $statuses;
    }

    public function testDockerBench(): void
    {
        $report = BenchmarkParser::parse("\xEF\xBB\xBF" . self::fixture('docker-bench.json'));

        $this->assertSame(BenchmarkParser::TOOL_DOCKER_BENCH, $report['tool']);
        $this->assertSame('1.6.0', $report['tool_version']);
        $this->assertNotNull($report['scan_date']);
        $this->assertSame([1, 1, 3], [$report['passed'], $report['failed'], $report['unchecked']]);
        // Manuel en WARN, INFO et NOTE : ni conforme ni en échec.
        $this->assertSame(
            ['1.1' => 'pass', '1.2' => 'fail', '1.3' => 'unchecked', '1.4' => 'unchecked', '1.5' => 'unchecked'],
            self::statuses($report)
        );
    }

    public function testKubeBenchWithAndWithoutTotals(): void
    {
        $report = BenchmarkParser::parse(self::fixture('kube-bench.json'));

        $this->assertSame(BenchmarkParser::TOOL_KUBE_BENCH, $report['tool']);
        $this->assertSame('cis-1.9', $report['benchmark']);
        $this->assertSame('node', $report['scope']);
        $this->assertSame([1, 1, 2], [$report['passed'], $report['failed'], $report['unchecked']]);
        $this->assertSame('unchecked', self::statuses($report)['4.1.3']);

        // « kube-bench --json --nototals » : la liste des Controls seule.
        $list = json_encode(json_decode(self::fixture('kube-bench.json'), true)['Controls']);
        $this->assertSame($report, BenchmarkParser::parse((string) $list));
    }

    public function testKubescape(): void
    {
        $report = BenchmarkParser::parse(self::fixture('kubescape.json'));

        $this->assertSame(BenchmarkParser::TOOL_KUBESCAPE, $report['tool']);
        $this->assertSame('v4.0.23', $report['tool_version']);
        $this->assertSame('MITRE, NSA', $report['benchmark']);
        $this->assertSame([1, 1, 2], [$report['passed'], $report['failed'], $report['unchecked']]);
        $checks = array_column(array_merge(...array_column($report['sections'], 'checks')), null, 'id');
        $this->assertSame(['apps/v1/boutique/Deployment/web'], $checks['C-9001']['resources']);
        $this->assertSame([], $checks['C-9002']['resources']);
        $this->assertTrue($checks['C-9003']['manual']);
    }

    public function testRateAndComparison(): void
    {
        $this->assertNull(BenchmarkParser::rate(0, 0));
        $this->assertSame(66, BenchmarkParser::rate(2, 1));

        $sections = static fn (string ...$statuses): array => [['id' => '1', 'title' => '', 'checks' => array_map(
            static fn (int $i, string $status): array => [
                'id' => '1.' . $i, 'title' => '', 'status' => $status, 'manual' => false, 'resources' => [],
            ],
            array_keys($statuses),
            $statuses
        )]];
        $this->assertSame(
            ['new_failures' => ['1.0'], 'fixed' => ['1.1']],
            BenchmarkParser::compare($sections('pass', 'fail', 'fail'), $sections('fail', 'pass', 'unchecked', 'fail'))
        );
    }

    /** @return iterable<string, array{string, string}> */
    public static function refused(): iterable
    {
        yield 'vide' => ['  ', ScanReportException::EMPTY];
        yield 'tronqué' => [substr(self::fixture('docker-bench.json'), 0, 200), ScanReportException::INVALID_JSON];
        yield 'pas du JSON' => ['[INFO] 1 - Host', ScanReportException::INVALID_JSON];
        yield 'trop imbriqué' => [str_repeat('[', 200) . str_repeat(']', 200), ScanReportException::TOO_DEEP];
        yield 'texte seul' => ['"abc"', ScanReportException::UNKNOWN_FORMAT];
        yield 'rapport de Trivy' => [self::fixture('trivy.json'), ScanReportException::UNKNOWN_FORMAT];
        yield 'rapport de Grype' => [self::fixture('grype.json'), ScanReportException::UNKNOWN_FORMAT];
        yield 'SARIF' => [self::fixture('scout.sarif'), ScanReportException::UNKNOWN_FORMAT];
        yield 'aucun contrôle' => [
            '{"dockerbenchsecurity": "1.6.0", "tests": []}', ScanReportException::UNKNOWN_FORMAT,
        ];
        yield 'controls sans rôle' => ['{"Controls": [{"tests": []}]}', ScanReportException::UNKNOWN_FORMAT];
        yield 'types inattendus' => [
            '{"dockerbenchsecurity": 1, "tests": [{"results": "x"}, 4, null]}', ScanReportException::UNKNOWN_FORMAT,
        ];
        $checks = array_fill(0, BenchmarkParser::MAX_CHECKS + 1, ['id' => '1', 'result' => 'PASS']);
        yield 'trop de contrôles' => [
            (string) json_encode(['dockerbenchsecurity' => '1', 'tests' => [['results' => $checks]]]),
            ScanReportException::TOO_MANY,
        ];
    }

    #[DataProvider('refused')]
    public function testRefused(string $content, string $reason): void
    {
        try {
            BenchmarkParser::parse($content);
            $this->fail('Rapport accepté.');
        } catch (ScanReportException $e) {
            $this->assertSame($reason, $e->reason);
        }
    }

    public function testHostileValuesAreBounded(): void
    {
        $report = BenchmarkParser::parse((string) json_encode([
            'dockerbenchsecurity' => str_repeat('v', 500),
            'start' => 'http://169.254.169.254/',
            'tests' => [['id' => ['x'], 'desc' => str_repeat('s', 5000), 'results' => [
                [
                    'id' => str_repeat('1', 500), 'result' => ['PASS'],
                    'desc' => "<script>\x00\n" . str_repeat('d', 5000),
                ],
                ['id' => ['pas un texte'], 'result' => 'PASS'],
            ]]],
        ]));

        $check = $report['sections'][0]['checks'][0];
        $this->assertSame(32, mb_strlen($report['tool_version']));
        $this->assertNull($report['scan_date']);
        $this->assertSame('', $report['sections'][0]['id']);
        $this->assertSame(64, mb_strlen($check['id']));
        $this->assertSame(300, mb_strlen($check['title']));
        $this->assertStringNotContainsString("\x00", $check['title']);
        $this->assertSame(BenchmarkParser::UNCHECKED, $check['status']);
        $this->assertCount(1, $report['sections'][0]['checks']);
    }
}

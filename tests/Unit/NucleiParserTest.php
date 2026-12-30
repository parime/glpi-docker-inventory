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

use GlpiPlugin\Dockerinventory\Nuclei\NucleiParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Lecture du JSONL de Nuclei (#74) : champs gardés, lignes illisibles, secrets, périmètre du scan.
 */
final class NucleiParserTest extends TestCase
{
    private const NOW = '2026-06-01 12:00:00';

    private static function fixture(): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/scans/nuclei.jsonl');
    }

    /** @param array<string, mixed> $values */
    private static function line(array $values = []): string
    {
        return (string) json_encode($values + [
            'template-id'    => 'exemple',
            'info'           => ['name' => 'Exemple', 'severity' => 'high'],
            'type'           => 'http',
            'host'           => 'app.example.com',
            'port'           => '443',
            'scheme'         => 'https',
            'url'            => 'https://app.example.com',
            'matched-at'     => 'https://app.example.com/a',
            'timestamp'      => '2026-05-04T09:15:02Z',
            'matcher-status' => true,
        ], JSON_UNESCAPED_SLASHES);
    }

    /** @return array<string, mixed> */
    private static function first(string $content): array
    {
        $findings = NucleiParser::parse($content, self::NOW)['findings'];
        self::assertCount(1, $findings);

        return array_values($findings)[0];
    }

    public function testFixtureIsReadWithoutItsSecrets(): void
    {
        $report = NucleiParser::parse(self::fixture(), self::NOW);

        $this->assertSame(7, $report['lines']);
        $this->assertSame(0, $report['invalid']);
        $this->assertCount(5, $report['findings']);
        $first = array_values($report['findings'])[0];
        $this->assertSame('critical', $first['severity']);
        $this->assertSame(['CVE-2099-0001'], $first['cves']);
        $this->assertSame(['boutique.example.com', 443, '/panier'], [$first['host'], $first['port'], $first['path']]);
        $this->assertSame('https://boutique.example.com:443', $first['target']);
        $this->assertSame('https://cloud.projectdiscovery.io/public/CVE-2099-0001', $first['template_url']);
        $this->assertStringNotContainsString('fictif-', (string) json_encode($report));
        $this->assertStringNotContainsString('valeur-fictive', (string) json_encode($report));
        // Modèle lancé sans rien trouver, et cible que Nuclei n'a pas pu joindre.
        $this->assertSame(
            [NucleiParser::pair('https://admin.example.com:443', 'CVE-2099-0002')],
            array_keys($report['tested'])
        );
        $this->assertSame(['https://injoignable.example.com:443' => true], $report['failed']);
        $this->assertLessThan($report['end'], $report['begin']);
    }

    public function testInvalidLinesAreCountedAndTheRestIsKept(): void
    {
        $lines = [
            self::line(), '', 'pas du json', '[]', '"texte"', '{"template-id":"x"}',
            self::line(['matcher-status' => 'true']), self::line(['timestamp' => 'hier matin peut-être']),
            self::line(['timestamp' => '2027-01-01T00:00:00Z']), self::line(['template-id' => ['x']]),
            self::line(['host' => '', 'url' => '', 'matched-at' => '']), self::line(['info' => 'x']),
            str_repeat('[', 100) . str_repeat(']', 100), str_repeat('x', NucleiParser::MAX_LINE + 1),
        ];
        $report = NucleiParser::parse("\xEF\xBB\xBF" . implode("\r\n", $lines), self::NOW);

        $this->assertSame(13, $report['lines']);
        $this->assertSame(12, $report['invalid']);
        $this->assertCount(1, $report['findings']);
    }

    /** @return iterable<string, array{string, string}> */
    public static function refusals(): iterable
    {
        yield 'vide' => [" \n", ScanReportException::EMPTY];
        yield 'autre format' => ['{"matches": []}', ScanReportException::UNKNOWN_FORMAT];
        yield 'tableau JSON' => ['[' . self::line() . ']', ScanReportException::UNKNOWN_FORMAT];
        yield 'trop gros' => [str_repeat(' ', NucleiParser::MAX_BYTES + 1), ScanReportException::TOO_LARGE];
        yield 'trop de lignes' => [str_repeat("x\n", NucleiParser::MAX_LINES + 1), ScanReportException::TOO_MANY];
    }

    #[DataProvider('refusals')]
    public function testUnusableFileIsRefused(string $content, string $reason): void
    {
        try {
            NucleiParser::parse($content, self::NOW);
            $this->fail('fichier accepté');
        } catch (ScanReportException $e) {
            $this->assertSame($reason, $e->reason);
        }
    }

    public function testTooManyFindingsAreRefusedAndNotCut(): void
    {
        $lines = [];
        for ($i = 0; $i <= NucleiParser::MAX_FINDINGS; $i++) {
            $lines[] = self::line(['template-id' => 'exemple-' . $i]);
        }
        $this->expectExceptionObject(new ScanReportException(ScanReportException::TOO_MANY));
        NucleiParser::parse(implode("\n", $lines), self::NOW);
    }

    public function testEmptyFileIsAcceptedForADeclaredScan(): void
    {
        $report = NucleiParser::parse('', self::NOW, true);

        $this->assertSame([], $report['findings']);
        $this->assertNull($report['end']);
    }

    public function testUntrustedValuesAreCleaned(): void
    {
        $finding = self::first(self::line([
            'info'         => [
                'name' => "Nom\x00\nsur deux\tlignes", 'severity' => 'Grave',
                'classification' => ['cve-id' => 'cve-2099-0003, <script>'],
            ],
            'url'          => 'https://utilisateur:motdepasse@app.example.com/base/?cle=1#x',
            'matched-at'   => 'https://utilisateur:motdepasse@app.example.com/base/a?cle=1#x',
            'template-url' => 'javascript:alert(1)',
            'ip'           => 'pas une adresse',
        ]));

        $this->assertSame('Nom sur deux lignes', $finding['name']);
        $this->assertSame('unknown', $finding['severity']);
        $this->assertSame(['CVE-2099-0003'], $finding['cves']);
        $this->assertSame('https://app.example.com:443/base', $finding['target']);
        $this->assertSame('/base/a', $finding['path']);
        $this->assertSame('', $finding['template_url']);
        $this->assertSame('', $finding['ip']);
        foreach (['ftp://example.com/x', 'https://a:b@example.com/', 'https://', '//example.com'] as $url) {
            $this->assertSame('', self::first(self::line(['template-url' => $url]))['template_url'], $url);
        }
    }

    public function testNetworkResultsAndFallbacks(): void
    {
        // Modèle réseau : adresse « hôte:port » sans schéma.
        $finding = self::first(self::line([
            'type' => 'tcp', 'url' => null, 'scheme' => '', 'host' => 'srv1.example.com', 'port' => '22',
            'matched-at' => 'srv1.example.com:2222', 'matcher-name' => null, 'extractor-name' => 'version',
        ]));
        $this->assertSame('srv1.example.com:22', $finding['target']);
        $this->assertSame(['srv1.example.com', 2222, 'version'], [
            $finding['host'], $finding['port'], $finding['matcher'],
        ]);
        // Cible sautée : « host » porte l'adresse complète ; IPv6 entre crochets.
        $finding = self::first(
            self::line(['url' => null, 'host' => 'https://[2001:db8::1]:8443', 'matched-at' => null])
        );
        $this->assertSame('https://[2001:db8::1]:8443', $finding['target']);
        $this->assertSame('2001:db8::1', $finding['host']);
        $this->assertSame('2001:db8::1', NucleiParser::address('2001:db8::1')['host'] ?? null);
        $this->assertNull(NucleiParser::address('http://exemple invalide/'));
        $this->assertNull(NucleiParser::address('http:///x'));
    }

    public function testSameFindingIsMergedAndDatesAreKept(): void
    {
        $report = NucleiParser::parse(implode("\n", [
            self::line(['timestamp' => '2026-05-04T10:00:00Z', 'matched-at' => 'https://app.example.com/recent']),
            self::line(['timestamp' => '2026-05-04T09:00:00Z']),
            self::line(['timestamp' => '2026-05-04T11:00:00Z', 'matcher-status' => false]),
            self::line(['matcher-name' => 'autre']),
        ]), self::NOW);

        $this->assertCount(2, $report['findings']);
        $finding = array_values($report['findings'])[0];
        $this->assertSame('/recent', $finding['path']);
        $this->assertLessThan($finding['last'], $finding['first']);
        // Le modèle a trouvé quelque chose : sa ligne « rien trouvé » ne prouve rien.
        $this->assertSame([], $report['tested']);
    }

    public function testSlightlyFutureDateIsBroughtBackToNow(): void
    {
        $this->assertSame('2026-05-04 01:00:00', NucleiParser::parse(
            self::line(['timestamp' => '2026-05-04T20:00:00Z']),
            '2026-05-04 01:00:00'
        )['end']);
    }

    public function testScopeCoversOnlyWhatWasDeclared(): void
    {
        $scope = NucleiParser::scope("https://app.example.com/\r\n\nsrv1.example.com:9100\nsite.example.com\n<x>");
        $this->assertCount(3, $scope['targets']);
        $this->assertSame(['<x>'], $scope['invalid']);
        foreach (
            [
                'https://app.example.com:443'      => true,
                'http://app.example.com:80'        => false,
                'https://app.example.com:8443'     => false,
                'https://app.example.com:443/base' => false,
                'http://srv1.example.com:9100'     => true,
                'http://srv1.example.com:80'       => false,
                'https://site.example.com:443'     => true,
                'https://site.example.com:8443'    => false,
                'https://autre.example.com:443'    => false,
                ''                                 => false,
            ] as $target => $expected
        ) {
            $this->assertSame($expected, NucleiParser::inScope($target, $scope['targets']), $target);
        }
    }
}

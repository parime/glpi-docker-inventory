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

use GlpiPlugin\Dockerinventory\Digest\DigestRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Règles du récapitulatif périodique (#86) : échéance, nouveautés, mémoire, regroupement.
 *
 * @phpstan-import-type Fact from DigestRules
 */
final class DigestRulesTest extends TestCase
{
    /**
     * @param array{int, int}|null $counts
     * @param array<string, string> $data
     * @return Fact
     */
    private static function fact(
        string $key,
        string $section = DigestRules::SECTION_VERSIONS,
        ?array $counts = null,
        array $data = [],
        int $service = 1
    ): array {
        return [
            'section' => $section, 'key' => $key, 'services_id' => $service, 'service' => 'web' . $service,
            'stack' => 'boutique', 'image' => 'nginx:1.25', 'data' => $data,
        ] + ($counts === null ? [] : ['counts' => $counts]);
    }

    /**
     * @return iterable<string, array{string, string, string, bool}>
     */
    public static function dueDates(): iterable
    {
        yield 'jamais passé' => ['', 'weekly', '2026-03-10 08:00:00', true];
        yield 'jour, même jour' => ['2026-03-10 08:00:00', 'daily', '2026-03-10 23:00:00', false];
        yield 'jour, le lendemain plus tôt' => ['2026-03-10 08:00:00', 'daily', '2026-03-11 07:00:00', true];
        yield 'semaine, six jours' => ['2026-03-10 08:00:00', 'weekly', '2026-03-16 08:00:00', false];
        yield 'semaine, sept jours' => ['2026-03-10 08:00:00', 'weekly', '2026-03-17 07:59:00', true];
        yield 'mois, trente jours' => ['2026-03-10 08:00:00', 'monthly', '2026-04-09 08:00:00', false];
        yield 'mois, un mois' => ['2026-03-10 08:00:00', 'monthly', '2026-04-10 08:00:00', true];
        yield 'période inconnue : semaine' => ['2026-03-10 08:00:00', 'x', '2026-03-16 08:00:00', false];
    }

    #[DataProvider('dueDates')]
    public function testDigestIsDueByDay(string $last, string $period, string $today, bool $expected): void
    {
        $this->assertSame($expected, DigestRules::isDue($last, $period, $today));
    }

    public function testPeriodStart(): void
    {
        $this->assertSame('2026-03-03', DigestRules::periodStart('weekly', '2026-03-10 08:00:00'));
        $this->assertSame('2026-02-10', DigestRules::periodStart('monthly', '2026-03-10'));
    }

    public function testOnlyNewFactsAreFresh(): void
    {
        $known = DigestRules::remember([], [self::fact('m:1:nginx:2')], '2026-03-10 08:00:00');
        $this->assertSame([], DigestRules::fresh([self::fact('m:1:nginx:2')], $known));
        $fresh = DigestRules::fresh([self::fact('m:1:nginx:2'), self::fact('m:1:nginx:3')], $known);
        $this->assertSame(['m:1:nginx:3'], array_column($fresh, 'key'));
    }

    public function testCountsAreFreshOnlyWhenTheyRise(): void
    {
        $section = DigestRules::SECTION_VULNERABILITIES;
        $fact = static fn (int $critical, int $high): array => self::fact('h:1', $section, [$critical, $high]);
        $this->assertSame([], DigestRules::fresh([$fact(0, 0)], []));
        $this->assertCount(1, DigestRules::fresh([$fact(0, 2)], []));

        $known = DigestRules::remember([], [$fact(3, 5)], '2026-03-10');
        $this->assertSame([], DigestRules::fresh([$fact(3, 5)], $known));
        $this->assertSame([], DigestRules::fresh([$fact(1, 5)], $known));
        $this->assertCount(1, DigestRules::fresh([$fact(4, 0)], $known));

        // Baisse retenue : la hausse suivante se compare au dernier relevé.
        $known = DigestRules::remember($known, [$fact(1, 5)], '2026-03-17');
        $fresh = DigestRules::fresh([$fact(2, 5)], $known);
        $line = DigestRules::lines($fresh, $known)[$section][0];
        $this->assertSame([2, 5, [1, 5]], [$line['critical'], $line['high'], $line['previous']]);
    }

    public function testMemoryKeepsMissingFactsForAWhile(): void
    {
        $known = DigestRules::remember([], [self::fact('a')], '2026-01-01');
        $this->assertArrayHasKey('a', DigestRules::remember($known, [], '2026-03-01'));
        $this->assertArrayNotHasKey('a', DigestRules::remember($known, [], '2026-06-01'));
    }

    public function testMemorySurvivesStorageAndRejectsGarbage(): void
    {
        $facts = [self::fact('a'), self::fact('h:1', DigestRules::SECTION_VULNERABILITIES, [1, 2])];
        $known = DigestRules::remember([], $facts, '2026-03-10');
        $this->assertSame($known, DigestRules::decode((string) json_encode($known)));
        $this->assertSame([], DigestRules::decode(''));
        $this->assertSame([], DigestRules::decode('{"a": 1, "b": {"d": 3}}'));
        $this->assertSame(['a' => ['d' => '2026-03-10']], DigestRules::decode('{"a":{"d":"2026-03-10","n":[1]}}'));
    }

    public function testVulnerabilitiesOfAServiceShareOneLine(): void
    {
        $section = DigestRules::SECTION_VULNERABILITIES;
        $lines = DigestRules::lines([
            self::fact('r:9:x', DigestRules::SECTION_RETIRED, null, ['date' => '2026-03-01'], 9),
            self::fact('v:1:CVE-1', $section, null, ['cve' => 'CVE-1', 'severity' => 'high']),
            self::fact('v:2:CVE-1', $section, null, ['cve' => 'CVE-1', 'severity' => 'critical'], 2),
            self::fact('v:2:CVE-2', $section, null, ['cve' => 'CVE-2', 'severity' => 'high'], 2),
        ], []);
        $this->assertSame([$section, DigestRules::SECTION_RETIRED], array_keys($lines));
        // Service le plus touché d'abord.
        $this->assertSame([2, 1], array_column($lines[$section], 'services_id'));
        $this->assertSame(['CVE-1', 'CVE-2'], $lines[$section][0]['cves']);
        $this->assertSame([1, 1], [$lines[$section][0]['critical'], $lines[$section][0]['high']]);
    }

    public function testMajorNumber(): void
    {
        $this->assertSame('17', DigestRules::major('v17.2-alpine'));
        $this->assertSame('17', DigestRules::major('17'));
        $this->assertSame('latest', DigestRules::major('latest'));
    }
}

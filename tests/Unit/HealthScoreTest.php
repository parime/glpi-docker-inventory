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

use GlpiPlugin\Dockerinventory\Score\HealthScore;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Règle du score de santé (#83) : poids, données absentes, seuils, note d'une application.
 */
final class HealthScoreTest extends TestCase
{
    private const PERFECT = [
        HealthScore::VULNERABILITIES => 'none',
        HealthScore::EOL             => 'supported',
        HealthScore::VERSION         => 'none',
        HealthScore::REGISTRY        => 'managed',
        HealthScore::TAG             => HealthScore::LEVEL_VERSIONED,
    ];

    /**
     * @return iterable<string, array{array<string, string>, string, int|null, int}>
     */
    public static function services(): iterable
    {
        yield 'rien à signaler' => [self::PERFECT, 'A', 100, 100];
        yield 'correctif disponible' => [[HealthScore::VERSION => 'patch'] + self::PERFECT, 'A', 96, 100];
        yield 'version majeure de retard' => [[HealthScore::VERSION => 'major'] + self::PERFECT, 'B', 85, 100];
        yield 'image sans support' => [[HealthScore::EOL => 'eol'] + self::PERFECT, 'C', 75, 100];
        yield 'faille critique' => [[HealthScore::VULNERABILITIES => 'critical'] + self::PERFECT, 'D', 60, 100];
        yield 'faille exploitée' => [[HealthScore::VULNERABILITIES => 'kev'] + self::PERFECT, 'D', 60, 100];
        yield 'faille critique et sans support' => [
            [HealthScore::VULNERABILITIES => 'critical', HealthScore::EOL => 'eol'] + self::PERFECT, 'E', 35, 100,
        ];
        yield 'tout va mal' => [[
            HealthScore::VULNERABILITIES => 'critical', HealthScore::EOL => 'eol', HealthScore::VERSION => 'major',
            HealthScore::REGISTRY => 'unmanaged', HealthScore::TAG => HealthScore::LEVEL_LATEST,
        ], 'F', 0, 100];
        // Donnée absente : hors du calcul, ni bonne ni mauvaise.
        yield 'sans analyse de vulnérabilités' => [
            [HealthScore::VULNERABILITIES => '', HealthScore::EOL => 'eol'] + self::PERFECT, 'D', 58, 60,
        ];
        yield 'niveau inconnu : donnée absente' => [
            [HealthScore::VERSION => 'untrackable'] + self::PERFECT, 'A', 100, 85,
        ];
        // Image jamais analysée ou analyse trop ancienne (niveau vide) : au mieux B, score inchangé.
        yield 'vulnérabilités absentes, reste parfait' => [
            array_diff_key(self::PERFECT, [HealthScore::VULNERABILITIES => 0]), 'B', 100, 60,
        ];
        yield 'analyse trop ancienne, reste parfait' => [
            [HealthScore::VULNERABILITIES => ''] + self::PERFECT, 'B', 100, 60,
        ];
        // Registre et tag seuls : jamais un A.
        yield 'données insuffisantes' => [
            [HealthScore::REGISTRY => 'managed', HealthScore::TAG => HealthScore::LEVEL_VERSIONED], '', null, 20,
        ];
        yield 'aucune donnée' => [[], '', null, 0];
    }

    /**
     * @param array<string, string> $levels
     */
    #[DataProvider('services')]
    public function testServiceGrade(array $levels, string $grade, ?int $score, int $coverage): void
    {
        $result = HealthScore::evaluate($levels, ScoreSettings::defaults());
        $this->assertSame([$grade, $score, $coverage], [$result['grade'], $result['score'], $result['coverage']]);
    }

    public function testCriteriaTellWhatCostsPoints(): void
    {
        $result = HealthScore::evaluate([
            HealthScore::VULNERABILITIES => 'high',
            HealthScore::EOL             => 'supported',
            HealthScore::TAG             => HealthScore::LEVEL_LATEST,
        ], ScoreSettings::defaults());
        // Poids connus : 40 + 25 + 10 = 75 ; perdus : 28 + 10 = 38.
        $this->assertSame(49, $result['score']);
        $this->assertSame([
            HealthScore::VULNERABILITIES => HealthScore::STATE_LOSS,
            HealthScore::EOL             => HealthScore::STATE_OK,
            HealthScore::VERSION         => HealthScore::STATE_MISSING,
            HealthScore::REGISTRY        => HealthScore::STATE_MISSING,
            HealthScore::TAG             => HealthScore::STATE_LOSS,
            HealthScore::RUNTIME         => HealthScore::STATE_IGNORED,
        ], array_map(static fn (array $row): string => $row['state'], $result['criteria']));
        $this->assertSame(37.3, $result['criteria'][HealthScore::VULNERABILITIES]['points']);
        $this->assertSame(13.3, $result['criteria'][HealthScore::TAG]['points']);
        $this->assertSame(0.0, $result['criteria'][HealthScore::VERSION]['points']);
    }

    public function testWeightZeroRemovesTheCriterion(): void
    {
        $settings = ScoreSettings::defaults();
        $settings['weights'][HealthScore::REGISTRY] = 0;
        $result = HealthScore::evaluate([HealthScore::REGISTRY => 'unmanaged'] + self::PERFECT, $settings);
        $this->assertSame(100, $result['score']);
        $this->assertSame(100, $result['coverage']);
        $this->assertSame(HealthScore::STATE_IGNORED, $result['criteria'][HealthScore::REGISTRY]['state']);

        // Aucun poids : rien à noter, sans division par zéro.
        $settings['weights'] = array_fill_keys(array_keys($settings['weights']), 0);
        $this->assertNull(HealthScore::evaluate(self::PERFECT, $settings)['score']);
    }

    public function testApplianceTakesItsWorstService(): void
    {
        $defaults = ScoreSettings::defaults();
        $good = HealthScore::evaluate(self::PERFECT, $defaults);
        $bad = HealthScore::evaluate([HealthScore::EOL => 'eol'] + self::PERFECT, $defaults);
        $unknown = HealthScore::evaluate([], $defaults);

        $this->assertSame(
            ['grade' => 'C', 'score' => 75, 'capped' => false, 'worst' => 8, 'evaluated' => 2, 'total' => 3],
            HealthScore::appliance([7 => $good, 8 => $bad, 9 => $unknown])
        );
        $this->assertSame('A', HealthScore::appliance([7 => $good, 8 => $good])['grade']);
        // Un A ne se donne pas quand un service n'est pas évalué.
        $partial = HealthScore::appliance([7 => $good, 9 => $unknown]);
        $this->assertSame([HealthScore::NOT_EVALUATED, null], [$partial['grade'], $partial['score']]);
        foreach ([[], [9 => $unknown]] as $services) {
            $none = HealthScore::appliance($services);
            $this->assertSame(['', null, 0, 0], [$none['grade'], $none['score'], $none['worst'], $none['evaluated']]);
        }
    }

    public function testGradeIsLimitedToBWithoutScan(): void
    {
        $settings = ScoreSettings::defaults();
        $unscanned = [HealthScore::VULNERABILITIES => ''] + self::PERFECT;
        $this->assertTrue(HealthScore::evaluate($unscanned, $settings)['capped']);
        // Critère connu, note déjà à B ou en dessous, ou pas de note : rien à limiter.
        $unlimited = [
            self::PERFECT,
            [HealthScore::VULNERABILITIES => 'low'] + self::PERFECT,
            [HealthScore::VERSION => 'minor', HealthScore::REGISTRY => 'unmanaged'] + $unscanned,
            [HealthScore::EOL => 'eol'] + $unscanned,
            [],
        ];
        foreach ($unlimited as $levels) {
            $this->assertFalse(HealthScore::evaluate($levels, $settings)['capped']);
        }

        // Critère écarté par l'administrateur (poids 0) : pas de limite.
        $settings['weights'][HealthScore::VULNERABILITIES] = 0;
        $ignored = HealthScore::evaluate($unscanned, $settings);
        $this->assertSame(['A', 100, false], [$ignored['grade'], $ignored['score'], $ignored['capped']]);
    }

    public function testApplianceUsesTheLimitedGrade(): void
    {
        $defaults = ScoreSettings::defaults();
        // A avec 96, et B (limité) avec 100 : le moins bien noté est celui qui a B.
        $scanned = HealthScore::evaluate([HealthScore::VERSION => 'patch'] + self::PERFECT, $defaults);
        $limited = HealthScore::evaluate([HealthScore::VULNERABILITIES => ''] + self::PERFECT, $defaults);
        foreach ([[7 => $scanned, 8 => $limited], [8 => $limited, 7 => $scanned]] as $services) {
            $this->assertSame(
                ['grade' => 'B', 'score' => 100, 'capped' => true, 'worst' => 8, 'evaluated' => 2, 'total' => 2],
                HealthScore::appliance($services)
            );
        }
        // À note égale, le score départage ; la note n'est alors pas due à la limite.
        $late = HealthScore::evaluate([HealthScore::VERSION => 'major'] + self::PERFECT, $defaults);
        $appliance = HealthScore::appliance([8 => $limited, 9 => $late]);
        $this->assertSame([9, 'B', 85, false], [
            $appliance['worst'], $appliance['grade'], $appliance['score'], $appliance['capped'],
        ]);
    }

    public function testRankPutsUnknownLast(): void
    {
        $grades = ['', 'A', 'F', 'C'];
        usort($grades, static fn (string $a, string $b): int => HealthScore::rank($a) <=> HealthScore::rank($b));
        $this->assertSame(['F', 'C', 'A', ''], $grades);
    }

    /**
     * @return iterable<string, array{array<mixed>}>
     */
    public static function invalidSettings(): iterable
    {
        $defaults = ScoreSettings::defaults();
        yield 'vide' => [[]];
        yield 'poids absent' => [['weights' => [HealthScore::EOL => 10]] + $defaults];
        yield 'poids négatif' => [['weights' => [HealthScore::EOL => -1] + $defaults['weights']] + $defaults];
        yield 'poids trop grand' => [['weights' => [HealthScore::EOL => 101] + $defaults['weights']] + $defaults];
        yield 'poids non numérique' => [['weights' => [HealthScore::EOL => 'x'] + $defaults['weights']] + $defaults];
        yield 'poids tous nuls' => [
            ['weights' => array_fill_keys(array_keys($defaults['weights']), 0)] + $defaults,
        ];
        yield 'seuils non décroissants' => [['thresholds' => ['B' => 95] + $defaults['thresholds']] + $defaults];
        yield 'seuil nul' => [['thresholds' => ['E' => 0] + $defaults['thresholds']] + $defaults];
        yield 'part minimale nulle' => [['min_coverage' => 0] + $defaults];
        yield 'seuils en texte' => [['thresholds' => 'A'] + $defaults];
    }

    /**
     * @param array<mixed> $input
     */
    #[DataProvider('invalidSettings')]
    public function testInvalidSettingsAreRefused(array $input): void
    {
        $this->assertNull(ScoreSettings::normalize($input));
    }

    public function testFormValuesAreConverted(): void
    {
        $defaults = ScoreSettings::defaults();
        $this->assertSame($defaults, ScoreSettings::normalize([
            'weights'      => array_map('strval', $defaults['weights']) + ['autre' => '5'],
            'thresholds'   => array_map('strval', $defaults['thresholds']),
            'min_coverage' => '50',
            'save_score'   => '1',
        ]));
    }

    public function testEveryCriterionHasAWeightAndAFullRange(): void
    {
        $this->assertSame(array_keys(HealthScore::LOSS), array_keys(HealthScore::DEFAULT_WEIGHTS));
        $this->assertSame(100, array_sum(HealthScore::DEFAULT_WEIGHTS));
        foreach (HealthScore::LOSS as $criterion => $losses) {
            $this->assertSame([100, 0], [max($losses), min($losses)], $criterion);
        }
    }
}

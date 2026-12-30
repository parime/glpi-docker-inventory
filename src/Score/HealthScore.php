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

namespace GlpiPlugin\Dockerinventory\Score;

/**
 * Score de santé A à F d'un service et d'une application (#83). Fonctions pures, sans GLPI.
 *
 * Service : chaque critère a un poids (réglable) et un niveau constaté, qui fait perdre une part de
 * ce poids (LOSS). Un critère sans donnée n'est ni bon ni mauvais : il sort du calcul, qui se fait
 * sur les seuls critères connus.
 *
 *     score = 100 x (1 - somme(poids x perte) / somme(poids)), critères connus seulement
 *
 * En dessous de la part minimale de critères connus (réglable, en poids), pas de note.
 *
 * Critère vulnérabilités sans donnée (et de poids non nul) : la note est au mieux B, le score ne change
 * pas. Une image jamais analysée n'est pas une image sans faille.
 *
 * Application : la note de son service le moins bien noté. Un A demande que tous ses services actifs
 * soient évalués, sinon l'application n'est pas évaluée.
 *
 * @phpstan-type Criterion array{level: string, state: string, weight: int, loss: int, points: float}
 * @phpstan-type Result array{grade: string, score: int|null, coverage: int, capped: bool,
 *     criteria: array<string, Criterion>}
 * @phpstan-type Settings array{weights: array<string, int>, thresholds: array<string, int>, min_coverage: int}
 */
final class HealthScore
{
    public const VULNERABILITIES = 'vulnerabilities';
    public const EOL = 'eol';
    public const VERSION = 'version';
    public const REGISTRY = 'registry';
    public const TAG = 'tag';
    /** Alertes d'exécution récentes de Falco (#202) : hors du calcul tant que son poids est nul. */
    public const RUNTIME = 'runtime';

    /** Pas de note : données insuffisantes. */
    public const NOT_EVALUATED = '';

    public const GRADES = ['A', 'B', 'C', 'D', 'E', 'F'];

    /** Meilleure note possible quand les vulnérabilités ne sont pas connues. */
    public const MAX_GRADE_WITHOUT_SCAN = 'B';

    /** Critère sans donnée : hors du calcul. */
    public const STATE_MISSING = 'missing';
    /** Critère de poids nul : hors du calcul, par choix de l'administrateur. */
    public const STATE_IGNORED = 'ignored';
    public const STATE_OK = 'ok';
    public const STATE_LOSS = 'loss';

    /** Vulnérabilité du catalogue CISA KEV : aussi grave qu'une critique, quelle que soit sa gravité. */
    public const LEVEL_KEV = 'kev';
    public const LEVEL_LATEST = 'latest';
    public const LEVEL_UNVERSIONED = 'unversioned';
    public const LEVEL_VERSIONED = 'versioned';

    /**
     * Part du poids perdue (%) selon le niveau constaté. Codes de niveau : ceux de HarborMapper,
     * CycleMatcher, VersionComparator, HarborLinker et FalcoMapper. Un niveau absent d'ici est une donnée absente.
     */
    public const LOSS = [
        self::VULNERABILITIES => [
            self::LEVEL_KEV => 100, 'critical' => 100, 'high' => 70, 'medium' => 25, 'low' => 10, 'none' => 0,
        ],
        self::EOL      => ['eol' => 100, 'soon' => 40, 'supported' => 0],
        self::VERSION  => [
            'major' => 100, 'minor' => 50, 'patch' => 25, 'digest' => 25, 'prerelease' => 0, 'none' => 0,
        ],
        self::REGISTRY => ['unmanaged' => 100, 'managed' => 0],
        self::TAG      => [self::LEVEL_LATEST => 100, self::LEVEL_UNVERSIONED => 50, self::LEVEL_VERSIONED => 0],
        // Sans alerte, donnée absente : Falco ne surveille peut-être pas ce service.
        self::RUNTIME  => [
            'emergency' => 100, 'alert' => 100, 'critical' => 100, 'error' => 70, 'warning' => 40, 'notice' => 10,
            'informational' => 0, 'debug' => 0,
        ],
    ];

    /**
     * Poids par défaut (total 100) : une faille connue est un risque immédiat, une image sans support
     * n'aura plus de correctif ; le retard de version, le registre et l'étiquette sont surtout des
     * questions de maîtrise.
     */
    public const DEFAULT_WEIGHTS = [
        self::VULNERABILITIES => 40,
        self::EOL             => 25,
        self::VERSION         => 15,
        self::REGISTRY        => 10,
        self::TAG             => 10,
        self::RUNTIME         => 0,
    ];

    /**
     * Score minimal de chaque note (F en dessous de E). Avec les poids par défaut et tous les critères
     * connus : une image sans support seule donne C (75), une faille critique seule D (60), les deux E (35).
     */
    public const DEFAULT_THRESHOLDS = ['A' => 95, 'B' => 80, 'C' => 65, 'D' => 50, 'E' => 35];

    /** Part minimale des critères connus (% des poids) : la moitié, pour ne pas noter sur le seul nom de l'image. */
    public const DEFAULT_MIN_COVERAGE = 50;

    /**
     * @param array<string, string> $levels Critère => niveau constaté ; absent ou inconnu : donnée absente.
     * @param Settings $settings
     * @return Result
     */
    public static function evaluate(array $levels, array $settings): array
    {
        $total = array_sum($settings['weights']);
        $known = 0;
        $lost = 0.0;
        $criteria = [];
        foreach (self::LOSS as $criterion => $losses) {
            $weight = $settings['weights'][$criterion] ?? 0;
            $level = $levels[$criterion] ?? '';
            $loss = $losses[$level] ?? null;
            $state = match (true) {
                $weight <= 0   => self::STATE_IGNORED,
                $loss === null => self::STATE_MISSING,
                $loss === 0    => self::STATE_OK,
                default        => self::STATE_LOSS,
            };
            if ($weight > 0 && $loss !== null) {
                $known += $weight;
                $lost += $weight * $loss / 100;
            }
            $criteria[$criterion] = [
                'level' => $level, 'state' => $state, 'weight' => $weight, 'loss' => $loss ?? 0, 'points' => 0.0,
            ];
        }
        foreach ($criteria as $criterion => $row) {
            if ($row['state'] === self::STATE_LOSS) {
                $criteria[$criterion]['points'] = round($row['weight'] * $row['loss'] / $known, 1);
            }
        }
        // Arrondi vers le bas : 49,6 % de critères connus n'atteint pas un minimum de 50 %.
        $coverage = $total > 0 ? intdiv(100 * $known, $total) : 0;
        if ($known === 0 || $coverage < $settings['min_coverage']) {
            return [
                'grade' => self::NOT_EVALUATED, 'score' => null, 'coverage' => $coverage, 'capped' => false,
                'criteria' => $criteria,
            ];
        }
        $score = (int) round(100 * (1 - $lost / $known));
        $grade = self::grade($score, $settings['thresholds']);
        $capped = $criteria[self::VULNERABILITIES]['state'] === self::STATE_MISSING
            && self::rank($grade) > self::rank(self::MAX_GRADE_WITHOUT_SCAN);

        return [
            'grade'    => $capped ? self::MAX_GRADE_WITHOUT_SCAN : $grade,
            'score'    => $score,
            'coverage' => $coverage,
            'capped'   => $capped,
            'criteria' => $criteria,
        ];
    }

    /**
     * @param array<string, int> $thresholds
     */
    public static function grade(int $score, array $thresholds): string
    {
        foreach ($thresholds as $grade => $minimum) {
            if ($score >= $minimum) {
                return $grade;
            }
        }

        return 'F';
    }

    /**
     * Note d'une application d'après ses services actifs lisibles.
     *
     * @param array<int, Result> $services Résultats par identifiant de service.
     * @return array{grade: string, score: int|null, capped: bool, worst: int, evaluated: int, total: int}
     *     `worst` : service qui donne la note, 0 si aucun service n'est évalué.
     */
    public static function appliance(array $services): array
    {
        $worst = 0;
        $evaluated = 0;
        foreach ($services as $id => $service) {
            if ($service['score'] === null) {
                continue;
            }
            $evaluated++;
            if ($worst === 0 || self::compare($service, $services[$worst]) < 0) {
                $worst = $id;
            }
        }
        $grade = $worst > 0 ? $services[$worst]['grade'] : self::NOT_EVALUATED;
        if ($grade === 'A' && $evaluated < count($services)) {
            $grade = self::NOT_EVALUATED;
        }

        return [
            'grade'     => $grade,
            'score'     => $grade === self::NOT_EVALUATED ? null : $services[$worst]['score'],
            'capped'    => $grade !== self::NOT_EVALUATED && $services[$worst]['capped'],
            'worst'     => $worst,
            'evaluated' => $evaluated,
            'total'     => count($services),
        ];
    }

    /**
     * Ordre du moins bien noté au mieux noté : la note d'abord (elle peut être limitée à B malgré un
     * score plus élevé), le score ensuite.
     *
     * @param array{grade: string, score: int|null} $a
     * @param array{grade: string, score: int|null} $b
     */
    public static function compare(array $a, array $b): int
    {
        return [self::rank($a['grade']), $a['score'] ?? 0] <=> [self::rank($b['grade']), $b['score'] ?? 0];
    }

    /**
     * Rang d'une note, de la plus mauvaise (0) à la meilleure ; non évalué en dernier.
     */
    public static function rank(string $grade): int
    {
        $index = array_search($grade, self::GRADES, true);

        return $index === false ? count(self::GRADES) : count(self::GRADES) - 1 - (int) $index;
    }
}

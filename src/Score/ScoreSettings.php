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

use Config;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;

/**
 * Réglages du score de santé (#83) dans la configuration de GLPI (contexte « plugin:dockerinventory ») :
 * poids des critères, score minimal de chaque note, part minimale des critères connus.
 *
 * @phpstan-import-type Settings from HealthScore as ScoreValues
 */
final class ScoreSettings
{
    public const NAME = 'score_settings';

    /** Colonne « Score de santé » ajoutée une fois à l'affichage par défaut de la liste des services. */
    public const COLUMN_ADDED = 'score_column_added';

    public const MAX_WEIGHT = 100;

    /** @var ScoreValues|null */
    private static ?array $cache = null;

    /**
     * @return ScoreValues
     */
    public static function defaults(): array
    {
        return [
            'weights'      => HealthScore::DEFAULT_WEIGHTS,
            'thresholds'   => HealthScore::DEFAULT_THRESHOLDS,
            'min_coverage' => HealthScore::DEFAULT_MIN_COVERAGE,
        ];
    }

    /**
     * Réglages enregistrés, ceux par défaut s'ils sont absents ou illisibles.
     *
     * @return ScoreValues
     */
    public static function get(): array
    {
        if (self::$cache === null) {
            $values = Config::getConfigurationValues(Settings::CONTEXT, [self::NAME]);
            $decoded = json_decode((string) ($values[self::NAME] ?? ''), true);
            self::$cache = (is_array($decoded) ? self::normalize($decoded) : null) ?? self::defaults();
        }

        /** @var ScoreValues */
        return self::$cache;
    }

    /**
     * Réglages valides, ou null : nombres entiers de 0 à 100, au moins un poids non nul, scores
     * minimaux strictement décroissants de A à E, part minimale d'au moins 1 %.
     *
     * @param array<mixed> $input
     * @return ScoreValues|null
     */
    public static function normalize(array $input): ?array
    {
        if (is_array($input['weights'] ?? null)) {
            // Réglages enregistrés avant #202 : critère des alertes d'exécution absent, donc ignoré.
            $input['weights'] += [HealthScore::RUNTIME => HealthScore::DEFAULT_WEIGHTS[HealthScore::RUNTIME]];
        }
        $weights = self::integers($input['weights'] ?? null, array_keys(HealthScore::DEFAULT_WEIGHTS));
        $thresholds = self::integers($input['thresholds'] ?? null, array_keys(HealthScore::DEFAULT_THRESHOLDS));
        $coverage = self::integers($input, ['min_coverage']);
        if (
            $weights === null || $thresholds === null || $coverage === null
            || array_sum($weights) === 0 || $coverage['min_coverage'] < 1
        ) {
            return null;
        }
        $previous = self::MAX_WEIGHT + 1;
        foreach ($thresholds as $minimum) {
            if ($minimum >= $previous || $minimum < 1) {
                return null;
            }
            $previous = $minimum;
        }

        return ['weights' => $weights, 'thresholds' => $thresholds, 'min_coverage' => $coverage['min_coverage']];
    }

    /**
     * @param list<string> $keys
     * @return array<string, int>|null
     */
    private static function integers(mixed $values, array $keys): ?array
    {
        $result = [];
        foreach ($keys as $key) {
            $value = filter_var(is_array($values) ? ($values[$key] ?? null) : null, FILTER_VALIDATE_INT, [
                'options' => ['min_range' => 0, 'max_range' => self::MAX_WEIGHT],
            ]);
            if (!is_int($value)) {
                return null;
            }
            $result[$key] = $value;
        }

        return $result;
    }

    /**
     * Enregistre des réglages valides ; refuse les autres sans rien changer.
     *
     * @param array<mixed> $input
     */
    public static function save(array $input): bool
    {
        $values = self::normalize($input);
        if ($values === null) {
            return false;
        }
        Config::setConfigurationValues(Settings::CONTEXT, [self::NAME => (string) json_encode($values)]);
        self::$cache = null;

        return true;
    }

    /**
     * Retour aux valeurs par défaut.
     */
    public static function restoreDefaults(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::NAME]);
        self::$cache = null;
    }

    /**
     * Désinstallation : réglages retirés.
     */
    public static function uninstall(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::NAME, self::COLUMN_ADDED]);
        self::$cache = null;
    }

    public static function reset(): void
    {
        self::$cache = null;
    }
}

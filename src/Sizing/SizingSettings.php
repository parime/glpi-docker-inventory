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

namespace GlpiPlugin\Dockerinventory\Sizing;

use Config;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;

/**
 * Réglages du dimensionnement (#93) dans la configuration de GLPI : seuil de surdimensionnement, nombre
 * de mesures et durée sous lesquels rien n'est conclu. La mesure elle-même s'active sur chaque connexion.
 *
 * @phpstan-import-type Values from SizingRules
 */
final class SizingSettings
{
    public const NAME = 'sizing_settings';

    /** @var Values */
    public const DEFAULTS = ['threshold' => 50, 'min_samples' => 48, 'min_days' => 7];

    /** Bornes de chaque réglage ; la durée reste sous celle de l'historique (UsageStore::HISTORY_DAYS). */
    public const RANGES = [
        'threshold'   => ['min' => 5, 'max' => 95],
        'min_samples' => ['min' => 10, 'max' => 300],
        'min_days'    => ['min' => 1, 'max' => UsageStore::HISTORY_DAYS - 1],
    ];

    /**
     * @return Values
     */
    public static function get(): array
    {
        $values = Config::getConfigurationValues(Settings::CONTEXT, [self::NAME]);
        $decoded = json_decode((string) ($values[self::NAME] ?? ''), true);

        return (is_array($decoded) ? self::normalize($decoded) : null) ?? self::DEFAULTS;
    }

    /**
     * Réglages valides (nombres entiers dans leurs bornes), ou null.
     *
     * @param array<mixed> $input
     * @return Values|null
     */
    public static function normalize(array $input): ?array
    {
        $values = self::DEFAULTS;
        foreach (self::RANGES as $name => $range) {
            $value = filter_var($input[$name] ?? null, FILTER_VALIDATE_INT, [
                'options' => ['min_range' => $range['min'], 'max_range' => $range['max']],
            ]);
            if (!is_int($value)) {
                return null;
            }
            $values[$name] = $value;
        }

        return $values;
    }

    /**
     * Enregistre des réglages valides ; refuse les autres sans rien changer.
     *
     * @param array<mixed> $input
     */
    public static function save(array $input): bool
    {
        $values = self::normalize($input);
        if ($values !== null) {
            Config::setConfigurationValues(Settings::CONTEXT, [self::NAME => (string) json_encode($values)]);
        }

        return $values !== null;
    }

    public static function uninstall(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::NAME]);
    }
}

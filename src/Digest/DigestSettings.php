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

namespace GlpiPlugin\Dockerinventory\Digest;

use Config;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;

/**
 * Réglages du récapitulatif périodique (#86), dans la configuration de GLPI : activation (désactivé
 * par défaut), périodicité, rubriques ; et date du dernier récapitulatif terminé.
 */
final class DigestSettings
{
    public const ENABLED = 'digest_enabled';
    public const PERIOD = 'digest_period';
    public const SECTIONS = 'digest_sections';
    public const LAST_RUN = 'digest_last_run';

    private const NAMES = [self::ENABLED, self::PERIOD, self::SECTIONS, self::LAST_RUN];

    /**
     * Lit la configuration, que save() modifie : PHPStan ne doit pas mémoriser la valeur.
     *
     * @phpstan-impure
     * @return array{enabled: bool, period: string, sections: list<string>, last_run: string}
     */
    public static function get(): array
    {
        $values = Config::getConfigurationValues(Settings::CONTEXT, self::NAMES);
        $sections = isset($values[self::SECTIONS])
            ? self::validSections(explode(',', (string) $values[self::SECTIONS]))
            : DigestRules::SECTIONS;

        return [
            'enabled'  => (string) ($values[self::ENABLED] ?? '0') === '1',
            'period'   => self::validPeriod((string) ($values[self::PERIOD] ?? '')),
            'sections' => $sections,
            'last_run' => (string) ($values[self::LAST_RUN] ?? ''),
        ];
    }

    /**
     * Enregistre les réglages ; refusé (false, rien d'écrit) si le récapitulatif est activé sans
     * aucune rubrique.
     *
     * @param array<mixed> $sections
     */
    public static function save(bool $enabled, string $period, array $sections): bool
    {
        $sections = self::validSections($sections);
        if ($enabled && $sections === []) {
            return false;
        }
        Config::setConfigurationValues(Settings::CONTEXT, [
            self::ENABLED  => $enabled ? '1' : '0',
            self::PERIOD   => self::validPeriod($period),
            self::SECTIONS => implode(',', $sections),
        ]);

        return true;
    }

    public static function saveLastRun(string $date): void
    {
        Config::setConfigurationValues(Settings::CONTEXT, [self::LAST_RUN => $date]);
    }

    public static function uninstall(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, self::NAMES);
    }

    private static function validPeriod(string $period): string
    {
        return isset(DigestRules::PERIODS[$period]) ? $period : DigestRules::PERIOD_WEEKLY;
    }

    /**
     * @param array<mixed> $sections
     * @return list<string>
     */
    private static function validSections(array $sections): array
    {
        return array_values(array_filter(
            DigestRules::SECTIONS,
            static fn (string $section): bool => in_array($section, $sections, true)
        ));
    }
}

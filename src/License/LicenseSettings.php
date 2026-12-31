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

namespace GlpiPlugin\Dockerinventory\License;

use Config;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;

/**
 * Licences à surveiller (#77), choisies par l'administrateur : une par ligne, identifiant SPDX, nom
 * libre ou motif avec « * ». Une liste vide ne signale plus rien.
 */
final class LicenseSettings
{
    public const NAME = 'watched_licenses';

    /** @var list<string> */
    public const DEFAULTS = ['AGPL-*'];

    public const MAX_PATTERNS = 100;
    public const MAX_LENGTH = 100;

    /**
     * @return list<string>
     */
    public static function get(): array
    {
        $values = Config::getConfigurationValues(Settings::CONTEXT, [self::NAME]);
        $decoded = json_decode((string) ($values[self::NAME] ?? ''), true);

        return is_array($decoded) ? array_values(array_filter($decoded, 'is_string')) : self::DEFAULTS;
    }

    /**
     * Texte saisi => motifs, null si une ligne est refusée (trop longue, ou sans lettre ni chiffre).
     *
     * @return list<string>|null
     */
    public static function parse(string $text): ?array
    {
        $patterns = [];
        foreach (preg_split('/\R/u', $text) ?: [] as $line) {
            $line = trim((string) preg_replace('/\s+/u', ' ', $line));
            if ($line === '') {
                continue;
            }
            if (!self::isPattern($line)) {
                return null;
            }
            $patterns[mb_strtolower($line)] ??= $line;
        }

        return count($patterns) > self::MAX_PATTERNS || !mb_check_encoding($text, 'UTF-8')
            ? null
            : array_values($patterns);
    }

    private static function isPattern(string $line): bool
    {
        return mb_strlen($line) <= self::MAX_LENGTH && preg_match('/[\p{L}\p{N}]/u', $line) === 1;
    }

    /**
     * Première ligne refusée, pour la nommer dans le message d'erreur ; vide si toutes conviennent.
     */
    public static function refusedLine(string $text): string
    {
        foreach (preg_split('/\R/u', $text) ?: [] as $line) {
            $line = trim((string) preg_replace('/\s+/u', ' ', $line));
            if ($line !== '' && !self::isPattern($line)) {
                return mb_substr($line, 0, self::MAX_LENGTH);
            }
        }

        return '';
    }

    public static function save(string $text): bool
    {
        $patterns = self::parse($text);
        if ($patterns !== null) {
            Config::setConfigurationValues(Settings::CONTEXT, [
                self::NAME => (string) json_encode($patterns, JSON_UNESCAPED_UNICODE),
            ]);
        }

        return $patterns !== null;
    }

    public static function uninstall(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::NAME]);
    }
}

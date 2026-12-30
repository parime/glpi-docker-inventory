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

namespace GlpiPlugin\Dockerinventory\Scan;

/**
 * Valeurs d'un rapport, chacune lue avec son type : analyses d'images (#73), bancs de conformité (#75),
 * constats Nuclei (#74), rapport de Harbor (#92).
 */
trait ReportValuesTrait
{
    /**
     * Date ISO 8601 => « AAAA-MM-JJ HH:MM:SS » (fuseau du serveur), null si absente ou invraisemblable.
     */
    private static function date(mixed $value): ?string
    {
        $value = self::str($value, 64);
        if ($value === '') {
            return null;
        }
        try {
            $date = new \DateTimeImmutable($value);
        } catch (\Exception) {
            return null;
        }
        $year = (int) $date->format('Y');
        if ($year < 2000 || $year > 2100) {
            return null;
        }

        return $date->setTimezone(new \DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }

    /**
     * @return array<mixed>
     */
    private static function arr(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }

    /**
     * Texte d'une valeur scalaire, sans caractère de contrôle, tronqué ; '' pour le reste.
     */
    private static function str(mixed $value, int $max): string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return '';
        }
        $value = (string) $value;
        if (!mb_check_encoding($value, 'UTF-8')) {
            return '';
        }
        $value = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value));

        return mb_substr($value, 0, $max);
    }
}

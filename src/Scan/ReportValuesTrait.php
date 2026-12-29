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
 * Lecture sûre d'un rapport déposé par une personne, commune aux analyses d'images (#73) et aux bancs
 * de conformité (#75) : taille et profondeur bornées (MAX_BYTES et MAX_DEPTH de la classe), chaque
 * valeur lue avec son type.
 */
trait ReportValuesTrait
{
    /**
     * JSON du rapport ; refusé s'il est trop gros, vide, trop profond ou invalide.
     */
    private static function decode(string $content): mixed
    {
        if (strlen($content) > self::MAX_BYTES) {
            throw new ScanReportException(ScanReportException::TOO_LARGE);
        }
        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }
        if (trim($content) === '') {
            throw new ScanReportException(ScanReportException::EMPTY);
        }
        try {
            return json_decode($content, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new ScanReportException(
                $e->getCode() === JSON_ERROR_DEPTH ? ScanReportException::TOO_DEEP : ScanReportException::INVALID_JSON
            );
        }
    }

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

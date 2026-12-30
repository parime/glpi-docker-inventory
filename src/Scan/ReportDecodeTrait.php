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
 * Lecture sûre d'un rapport déposé par une personne, commune aux analyses d'images (#73), aux constats
 * Nuclei (#74) et aux bancs de conformité (#75) : taille et profondeur bornées (MAX_BYTES et MAX_DEPTH de
 * la classe).
 */
trait ReportDecodeTrait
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
}

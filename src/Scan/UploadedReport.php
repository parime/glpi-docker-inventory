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
 * Fichier envoyé par un formulaire, lu dans une limite de taille ; jamais exécuté ni gardé.
 */
final class UploadedReport
{
    /**
     * @param mixed $file Entrée de $_FILES.
     * @throws ScanReportException Fichier absent (EMPTY) ou trop gros (TOO_LARGE).
     */
    public static function read(mixed $file, int $maxBytes): string
    {
        $error = is_array($file) ? (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
        if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
            throw new ScanReportException(ScanReportException::TOO_LARGE);
        }
        $path = is_array($file) ? ($file['tmp_name'] ?? null) : null;
        if ($error !== UPLOAD_ERR_OK || !is_string($path) || !is_uploaded_file($path)) {
            throw new ScanReportException(ScanReportException::EMPTY);
        }

        // Un octet de trop suffit au contrôle de taille du lecteur.
        return (string) file_get_contents($path, false, null, 0, $maxBytes + 1);
    }
}

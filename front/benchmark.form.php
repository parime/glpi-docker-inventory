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

use GlpiPlugin\Dockerinventory\Benchmark;
use GlpiPlugin\Dockerinventory\Benchmark\BenchmarkParser;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Service;

// Rapports de conformité (#75) : déposer un rapport ou en supprimer un, rien d'autre. Le fichier est lu
// dans la limite de taille, jamais exécuté ni gardé ; aucune page affichée.
Session::checkRight(Service::RIGHTNAME, READ);

if (isset($_POST['import_benchmark'])) {
    Session::checkRight(ImageScan::RIGHTNAME, CREATE);
    $file = $_FILES['report'] ?? null;
    $content = null;
    $error = __('Choisissez un fichier de rapport.', 'dockerinventory');
    if (is_array($file) && (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_INI_SIZE) {
        $error = Benchmark::errorLabels()['too_large'];
    } elseif (
        is_array($file) && (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
        && is_string($file['tmp_name'] ?? null) && is_uploaded_file($file['tmp_name'])
    ) {
        if ((int) filesize($file['tmp_name']) > BenchmarkParser::MAX_BYTES) {
            $error = Benchmark::errorLabels()['too_large'];
        } else {
            $content = (string) file_get_contents($file['tmp_name'], false, null, 0, BenchmarkParser::MAX_BYTES + 1);
        }
    }
    if ($content !== null) {
        $result = Benchmark::import($content, (string) ($file['name'] ?? ''), (string) ($_POST['target'] ?? ''));
        $error = $result['ok'] ? '' : $result['message'];
        if ($result['ok']) {
            Session::addMessageAfterRedirect(htmlescape($result['message']), false, INFO);
        }
    }
    if ($error !== '') {
        Session::addMessageAfterRedirect(htmlescape($error), false, ERROR);
    }
} elseif (isset($_POST['purge_benchmark'])) {
    Session::checkRight(ImageScan::RIGHTNAME, PURGE);
    $report = new Benchmark();
    $report->check((int) ($_POST['id'] ?? 0), PURGE);
    Benchmark::remove($report->getID());
    Session::addMessageAfterRedirect(htmlescape(__('Rapport supprimé.', 'dockerinventory')), false, INFO);
}

Html::redirect(Benchmark::getPageURL());

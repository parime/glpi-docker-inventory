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

use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Nuclei\NucleiParser;
use GlpiPlugin\Dockerinventory\NucleiFinding;
use GlpiPlugin\Dockerinventory\NucleiScan;
use GlpiPlugin\Dockerinventory\Service;

// Constats Nuclei (#74) : déposer un fichier de résultats, supprimer un import ou ajouter un constat à
// GRC Manager, rien d'autre. Le fichier est lu dans la limite de taille, jamais exécuté ni gardé ;
// aucune page affichée, aucun scan lancé.
Session::checkRight(Service::RIGHTNAME, READ);

if (isset($_POST['import_nuclei'])) {
    Session::checkRight(ImageScan::RIGHTNAME, CREATE);
    $file = $_FILES['report'] ?? null;
    $content = null;
    $error = __('Choisissez un fichier de rapport.', 'dockerinventory');
    if (is_array($file) && (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_INI_SIZE) {
        $error = NucleiScan::errorLabels()['too_large'];
    } elseif (
        is_array($file) && (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
        && is_string($file['tmp_name'] ?? null) && is_uploaded_file($file['tmp_name'])
    ) {
        if ((int) filesize($file['tmp_name']) > NucleiParser::MAX_BYTES) {
            $error = NucleiScan::errorLabels()['too_large'];
        } else {
            $content = (string) file_get_contents($file['tmp_name'], false, null, 0, NucleiParser::MAX_BYTES + 1);
        }
    }
    if ($content !== null) {
        $result = NucleiScan::import(
            $content,
            is_string($file['name'] ?? null) ? $file['name'] : '',
            is_string($_POST['scope'] ?? null) ? $_POST['scope'] : '',
            !empty($_POST['same_templates']),
            is_string($_POST['scan_date'] ?? null) ? $_POST['scan_date'] : ''
        );
        $error = $result['ok'] ? '' : $result['message'];
        if ($result['ok']) {
            Session::addMessageAfterRedirect(htmlescape($result['message']), false, INFO);
        }
        foreach ($result['notes'] as $note) {
            Session::addMessageAfterRedirect(htmlescape($note), false, WARNING);
        }
    }
    if ($error !== '') {
        Session::addMessageAfterRedirect(htmlescape($error), false, ERROR);
    }
} elseif (isset($_POST['purge_nuclei'])) {
    Session::checkRight(ImageScan::RIGHTNAME, PURGE);
    $scan = new NucleiScan();
    $scan->check((int) ($_POST['id'] ?? 0), PURGE);
    NucleiScan::remove($scan->getID());
    Session::addMessageAfterRedirect(htmlescape(__('Import supprimé.', 'dockerinventory')), false, INFO);
} elseif (isset($_POST['send_grc'])) {
    Session::checkRight(ImageScan::RIGHTNAME, CREATE);
    $finding = new NucleiFinding();
    $finding->check((int) ($_POST['id'] ?? 0), UPDATE);
    $result = NucleiFinding::sendToGrc($finding->getID());
    Session::addMessageAfterRedirect(htmlescape($result['message']), false, $result['ok'] ? INFO : ERROR);
}

Html::redirect(NucleiFinding::getPageURL());

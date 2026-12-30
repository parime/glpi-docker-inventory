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

use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\Scan\SbomParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\UploadedReport;
use GlpiPlugin\Dockerinventory\Service;

// SBOM des images (#77) : déposer un fichier ou supprimer un SBOM, rien d'autre ; aucune page affichée.
Session::checkRight(Service::RIGHTNAME, READ);

if (isset($_POST['import_sbom'])) {
    Session::checkRight(ImageSbom::RIGHTNAME, CREATE);
    $file = $_FILES['report'] ?? null;
    $url = ImageSbom::getPageURL();
    try {
        $result = ImageSbom::import(
            UploadedReport::read($file, SbomParser::MAX_BYTES),
            is_array($file) && is_string($file['name'] ?? null) ? $file['name'] : '',
            (string) ($_POST['reference'] ?? '')
        );
        $url = $result['ok'] ? ImageSbom::getPageURL(true, ['id' => $result['id']]) : $url;
    } catch (ScanReportException $e) {
        $result = ['ok' => false, 'message' => $e->reason === ScanReportException::TOO_LARGE
            ? ImageSbom::errorLabels()[$e->reason]
            : __('Choisissez un fichier de SBOM.', 'dockerinventory')];
    }
    Session::addMessageAfterRedirect(htmlescape($result['message']), false, $result['ok'] ? INFO : ERROR);
    Html::redirect($url);
} elseif (isset($_POST['purge_sbom'])) {
    Session::checkRight(ImageSbom::RIGHTNAME, PURGE);
    $sbom = new ImageSbom();
    $sbom->check((int) ($_POST['id'] ?? 0), PURGE);
    ImageSbom::remove($sbom->getID());
    Session::addMessageAfterRedirect(htmlescape(__('SBOM supprimé.', 'dockerinventory')), false, INFO);
}

Html::redirect(ImageSbom::getPageURL());

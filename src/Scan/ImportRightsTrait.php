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

use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Droits des rapports déposés par une personne, ceux des analyses importées (ImageScan) : lecture des
 * services, importer (CREATE, aussi pour modifier) et supprimer (PURGE). Rapports de conformité (#75) et
 * résultats Nuclei (#74).
 */
trait ImportRightsTrait
{
    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canUpdate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return ImageScan::canPurge();
    }
}

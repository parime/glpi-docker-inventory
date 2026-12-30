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

namespace GlpiPlugin\Dockerinventory\Helm;

/**
 * Contexte réseau de la lecture des dépôts de charts Helm (#88). En GLPI 12, les réseaux privés sont
 * refusés par défaut : un dépôt interne s'autorise en ajoutant cette classe à
 * GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS (config/local_define.php).
 */
class HelmContext extends \CommonGLPI
{
    public static function getTypeName($nb = 0)
    {
        return 'Helm';
    }
}

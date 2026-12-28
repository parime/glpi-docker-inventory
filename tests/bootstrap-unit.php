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

/**
 * Amorçage des seuls tests unitaires (tests/Unit), sans GLPI ni base : job « SonarQube Cloud » de
 * ci.yml. Les classes du plugin héritent de classes du cœur GLPI : des doublures minimales les
 * remplacent (Unit/Fixtures/glpi-stubs.php). Dans un vrai GLPI (CI officielle, job GLPI 11 et 12),
 * tests/bootstrap.php reste utilisé et les mêmes tests s'exécutent face au vrai cœur.
 */

require_once dirname(__DIR__) . '/vendor/autoload.php';
require_once __DIR__ . '/Unit/Fixtures/glpi-stubs.php';

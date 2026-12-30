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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

use PHPUnit\Framework\TestCase;

/**
 * Dépendances du plugin chargées par setup.php, comme dans GLPI : tests/bootstrap.php les charge
 * lui-même, d'où le processus PHP séparé.
 */
final class VendorLoadingTest extends TestCase
{
    public function testSetupLoadsTheYamlLibrary(): void
    {
        $plugin = dirname(__DIR__, 2);
        $code = 'require ' . var_export(dirname($plugin, 2) . '/vendor/autoload.php', true) . ';'
            . 'echo class_exists("Symfony\\\\Component\\\\Yaml\\\\Yaml") ? "yes" : "no", "|";'
            . 'require ' . var_export($plugin . '/setup.php', true) . ';'
            . 'echo class_exists("Symfony\\\\Component\\\\Yaml\\\\Yaml") ? "yes" : "no";';
        exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code), $output, $status);

        self::assertSame(0, $status, implode("\n", $output));
        self::assertStringEndsWith('|yes', implode("\n", $output));
    }
}

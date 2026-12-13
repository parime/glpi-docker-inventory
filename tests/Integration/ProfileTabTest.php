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

use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Profile;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\VolumeBackup;
use PHPUnit\Framework\TestCase;

/**
 * Onglet « Inventaire Docker » des profils : matrice des droits du plugin, montrée seulement à qui
 * lit les profils (droit « profile » du cœur) ET voit le plugin (on ne délègue pas un module qu'on
 * ne voit pas). Assertions sur les noms des droits, jamais sur des libellés traduits.
 */
final class ProfileTabTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $session = [];

    protected function setUp(): void
    {
        $this->session = $_SESSION['glpiactiveprofile'];
    }

    protected function tearDown(): void
    {
        $_SESSION['glpiactiveprofile'] = $this->session;
    }

    private function superAdminProfile(): \Profile
    {
        $profile = new \Profile();
        $this->assertTrue($profile->getFromDB((int) $_SESSION['glpiactiveprofile']['id']));

        return $profile;
    }

    /** @param-out bool $shown */
    private function render(\Profile $profile, ?bool &$shown = null): string
    {
        ob_start();
        try {
            $shown = Profile::displayTabContentForItem($profile);
        } finally {
            $output = (string) ob_get_clean();
        }

        return $output;
    }

    public function testTabListsEveryPluginRight(): void
    {
        $profile = $this->superAdminProfile();
        $this->assertNotSame('', (new Profile())->getTabNameForItem($profile));

        $output = $this->render($profile, $shown);

        $this->assertTrue($shown);
        $rights = [Service::RIGHTNAME, HardeningException::RIGHTNAME, VolumeBackup::RIGHTNAME, ImageScan::RIGHTNAME];
        foreach ($rights as $right) {
            $this->assertStringContainsString($right, $output);
        }
    }

    public function testNoTabOnANewProfileOrAnotherItem(): void
    {
        $tab = new Profile();
        $this->assertSame('', $tab->getTabNameForItem(new \Profile()));
        $this->assertSame('', $tab->getTabNameForItem(new \Computer()));
        $this->assertFalse(Profile::displayTabContentForItem(new \Profile()));
    }

    public function testRefusedWithoutProfileRightOrPluginRight(): void
    {
        $profile = $this->superAdminProfile();
        foreach (['profile', Service::RIGHTNAME] as $right) {
            $_SESSION['glpiactiveprofile'] = $this->session;
            $_SESSION['glpiactiveprofile'][$right] = 0;

            $this->assertSame('', (new Profile())->getTabNameForItem($profile), $right);
            $output = $this->render($profile, $shown);
            $this->assertFalse($shown, $right);
            $this->assertSame('', $output, $right);
        }
    }
}

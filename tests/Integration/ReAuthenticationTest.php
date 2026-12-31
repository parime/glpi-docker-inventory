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

use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\Compat\ReAuthentication;
use PHPUnit\Framework\TestCase;
use Session;
use User;

/**
 * Lien vers la fiche d'un compte : suit le droit de lecture des utilisateurs, avec ou sans la
 * demande de mot de passe de GLPI 12 (absente en ligne de commande, essayée en HTTP à part).
 */
final class ReAuthenticationTest extends TestCase
{
    public function testAccountLinkFollowsTheRightToReadUsers(): void
    {
        $id = (int) Session::getLoginUserID();
        $profile = $_SESSION['glpiactiveprofile'];
        try {
            $this->assertTrue(ReAuthentication::canReadUser(new User(), $id));
            $this->assertStringContainsString('user.form.php', AccessReview::userUrl($id));
            $this->assertFalse(ReAuthentication::canReadUser(new User(), 0));

            // Sans le droit de lire les utilisateurs : pas de lien vers le compte d'une autre personne.
            $other = (new User())->add(['name' => 'phpunit-compte-' . bin2hex(random_bytes(4))]);
            $this->assertGreaterThan(0, $other);
            $_SESSION['glpiactiveprofile']['user'] = 0;
            $this->assertFalse(ReAuthentication::canReadUser(new User(), (int) $other));
            $this->assertSame('', AccessReview::userUrl((int) $other));
        } finally {
            $_SESSION['glpiactiveprofile'] = $profile;
            if (isset($other)) {
                (new User())->delete(['id' => $other], true);
            }
        }
    }
}

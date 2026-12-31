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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Drift\EnvironmentRules;
use GlpiPlugin\Dockerinventory\FormDraft;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use PHPUnit\Framework\TestCase;

/**
 * Réglage refusé : la saisie est rendue une seule fois, au bon formulaire, et la ligne en cause est nommée.
 */
final class FormDraftTest extends TestCase
{
    public function testDraftIsGivenBackOnceToItsOwnForm(): void
    {
        FormDraft::keep('score', ['min_coverage' => '50', '_glpi_csrf_token' => 'jeton']);

        self::assertSame([], FormDraft::take('licenses'));
        self::assertSame(['min_coverage' => '50'], FormDraft::take('score'));
        self::assertSame([], FormDraft::take('score'));
    }

    public function testTextFallsBackToTheSavedValue(): void
    {
        self::assertSame('saisi', FormDraft::text(['champ' => 'saisi'], 'champ', 'enregistré'));
        self::assertSame('', FormDraft::text(['champ' => ''], 'champ', 'enregistré'));
        self::assertSame('enregistré', FormDraft::text(['champ' => ['tableau']], 'champ', 'enregistré'));
        self::assertSame('enregistré', FormDraft::text([], 'champ', 'enregistré'));
    }

    public function testRefusedEnvironmentRuleIsNamed(): void
    {
        self::assertSame('sans signe', EnvironmentRules::refusedLine("*-prod = Production\n\nsans signe\n* = X"));
        self::assertSame('', EnvironmentRules::refusedLine("*-prod = Production\n"));
        self::assertNull(EnvironmentRules::parseRules("*-prod = Production\nsans signe"));
    }

    public function testRefusedLicenseIsNamed(): void
    {
        self::assertSame('***', LicenseSettings::refusedLine("MIT\n\n***\n---"));
        self::assertSame(
            str_repeat('a', LicenseSettings::MAX_LENGTH),
            LicenseSettings::refusedLine(str_repeat('a', LicenseSettings::MAX_LENGTH + 1))
        );
        self::assertSame('', LicenseSettings::refusedLine("MIT\nAGPL-*"));
    }
}

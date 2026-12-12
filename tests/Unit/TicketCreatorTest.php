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

use GlpiPlugin\Dockerinventory\Ticket\TicketCreator;
use PHPUnit\Framework\TestCase;

/**
 * Création des tickets du plugin (#161) : champs de départ et création comme action du système.
 */
final class TicketCreatorTest extends TestCase
{
    private const SERVICE = ['entities_id' => 7, 'itilcategories_id' => 3, 'groups_id' => 5, 'appliances_id' => 9];

    public function testInputAddsConnectionSettingsOverTemplateFields(): void
    {
        $input = TicketCreator::input(['name' => 'Titre', 'urgency' => 4, 'type' => 1], self::SERVICE);

        $this->assertSame('Titre', $input['name']);
        $this->assertSame(4, $input['urgency']);
        $this->assertSame(1, $input['type']);
        $this->assertSame(7, $input['entities_id']);
        $this->assertSame(3, $input['itilcategories_id']);
        $this->assertSame(5, $input['_groups_id_assign']);
        $this->assertSame(['Appliance' => [9]], $input['items_id']);
    }

    public function testInputWithoutSettingsIsARequestWithoutActorNorItem(): void
    {
        $input = TicketCreator::input(
            ['itilcategories_id' => 8],
            ['entities_id' => 0, 'itilcategories_id' => 0, 'groups_id' => 0, 'appliances_id' => 0]
        );

        $this->assertSame(TicketCreator::DEMAND_TYPE, $input['type']);
        $this->assertSame(0, $input['entities_id']);
        // Catégorie du modèle gardée quand la connexion n'en choisit pas.
        $this->assertSame(8, $input['itilcategories_id']);
        $this->assertArrayNotHasKey('_groups_id_assign', $input);
        $this->assertArrayNotHasKey('items_id', $input);
    }

    public function testCreateRunsTheAdditionAsSystem(): void
    {
        $calls = [];
        $asSystem = static function (callable $fn) use (&$calls): mixed {
            $calls[] = 'système';

            return $fn();
        };
        $add = static function (array $input) use (&$calls): int {
            $calls[] = 'ajout ' . $input['name'];

            return 42;
        };

        $this->assertSame(42, (new TicketCreator($asSystem, $add))->create(['name' => 'T']));
        $this->assertSame(['système', 'ajout T'], $calls);
    }

    public function testFailedCreationGivesZero(): void
    {
        $asSystem = static fn (callable $fn): mixed => $fn();

        $this->assertSame(0, (new TicketCreator($asSystem, static fn (array $input): bool => false))->create([]));
        $this->assertSame(17, (new TicketCreator($asSystem, static fn (array $input): string => '17'))->create([]));
    }
}

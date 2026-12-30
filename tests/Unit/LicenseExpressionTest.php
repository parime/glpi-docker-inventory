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

use GlpiPlugin\Dockerinventory\License\LicenseExpression;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Expressions de licence SPDX (#77) comparées à la liste à surveiller.
 */
final class LicenseExpressionTest extends TestCase
{
    /**
     * @return iterable<string, array{list<string>, string}>
     */
    public static function levels(): iterable
    {
        yield 'identifiant seul' => [['AGPL-3.0-only'], LicenseExpression::APPLIES];
        yield 'casse ignorée' => [['agpl-3.0-ONLY'], LicenseExpression::APPLIES];
        yield 'autre licence' => [['LGPL-3.0-only'], LicenseExpression::NONE];
        yield 'et' => [['MIT AND AGPL-3.0-only'], LicenseExpression::APPLIES];
        yield 'ou évitable' => [['MIT OR AGPL-3.0-only'], LicenseExpression::CHOICE];
        yield 'ou en minuscules (SPDX 3)' => [['MIT or AGPL-3.0-only'], LicenseExpression::CHOICE];
        yield 'ou inévitable' => [['AGPL-3.0-only OR AGPL-1.0-only'], LicenseExpression::APPLIES];
        // AND avant OR : MIT seul reste un choix possible.
        yield 'priorité' => [['MIT OR BSD-3-Clause AND AGPL-3.0-only'], LicenseExpression::CHOICE];
        yield 'parenthèses' => [['(MIT OR BSD-3-Clause) AND AGPL-3.0-only'], LicenseExpression::APPLIES];
        yield 'choix imbriqué' => [['(MIT OR AGPL-3.0-only) AND ISC'], LicenseExpression::CHOICE];
        yield 'choix ou licence' => [['AGPL-1.0-only OR (MIT OR AGPL-3.0-only)'], LicenseExpression::CHOICE];
        yield 'exception' => [['AGPL-3.0-only WITH Classpath-exception-2.0'], LicenseExpression::APPLIES];
        yield 'ou ultérieure' => [['AGPL-3.0+'], LicenseExpression::APPLIES];
        yield 'référence nommée' => [['LicenseRef-1 AND MIT'], LicenseExpression::APPLIES];
        yield 'liste sans relation' => [['MIT', 'AGPL-3.0-only'], LicenseExpression::UNCLEAR];
        yield 'liste toute surveillée' => [['AGPL-1.0-only', 'AGPL-3.0-only'], LicenseExpression::APPLIES];
        yield 'liste sans surveillée' => [['MIT', 'ISC'], LicenseExpression::NONE];
        yield 'texte libre qui cite' => [['Voir AGPL-3.0, fichier COPYING'], LicenseExpression::UNCLEAR];
        yield 'texte libre identique' => [['Licence maison'], LicenseExpression::APPLIES];
        // Rien n'est deviné : un nom qui ne correspond à aucun motif n'est pas signalé.
        yield 'texte libre sans motif' => [['GNU Affero General Public License'], LicenseExpression::NONE];
    }

    /**
     * @param list<string> $items
     */
    #[DataProvider('levels')]
    public function testLevel(array $items, string $expected): void
    {
        $license = [
            'text' => implode(' ; ', $items), 'items' => $items,
            'names' => ['LicenseRef-1' => 'licence MAISON'], 'origin' => '',
        ];
        $this->assertSame($expected, LicenseExpression::level($license, ['AGPL-*', 'Licence maison']));
        $this->assertSame(LicenseExpression::NONE, LicenseExpression::level($license, []));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalid(): iterable
    {
        foreach (
            [
                '', '  ', 'MIT AND', 'AND MIT', 'MIT MIT', '(MIT', 'MIT)', '()', 'MIT WITH', 'MIT WITH (X)',
                'Public Domain', 'MIT/ISC', 'MIT, ISC', '+', 'Licence é',
            ] as $text
        ) {
            yield 'texte ' . json_encode($text) => [$text];
        }
        yield 'trop imbriquée' => [str_repeat('(', 60) . 'MIT' . str_repeat(')', 60)];
        yield 'trop longue' => [implode(' OR ', array_fill(0, 1500, 'MIT'))];
    }

    #[DataProvider('invalid')]
    public function testInvalidExpressionsAreFreeText(string $text): void
    {
        $this->assertNull(LicenseExpression::parse($text));
    }

    public function testFreeTextFlag(): void
    {
        $license = ['text' => '', 'items' => ['MIT', 'ISC'], 'names' => [], 'origin' => ''];
        $this->assertFalse(LicenseExpression::isFreeText($license));
        $this->assertTrue(LicenseExpression::isFreeText(['items' => ['MIT', 'domaine public']] + $license));
    }

    public function testPatterns(): void
    {
        $this->assertTrue(LicenseExpression::matches('SSPL-1.0', 'sspl-1.0'));
        $this->assertFalse(LicenseExpression::matches('SSPL-1x0', 'SSPL-1.0'));
        $this->assertFalse(LicenseExpression::matches('LAGPL-3.0', 'AGPL-*'));
        $this->assertTrue(LicenseExpression::matches('Une licence (maison)', '*(maison)'));

        $this->assertSame([], LicenseSettings::parse(" \r\n\n"));
        $this->assertSame(['AGPL-*', 'Licence maison'], LicenseSettings::parse("AGPL-*\r\n Licence   maison \nagpl-*"));
        $this->assertNull(LicenseSettings::parse('*'));
        $this->assertNull(LicenseSettings::parse(str_repeat('a', LicenseSettings::MAX_LENGTH + 1)));
        $this->assertNull(LicenseSettings::parse(implode("\n", range(1, LicenseSettings::MAX_PATTERNS + 1))));
    }
}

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

use DateTimeImmutable;
use DateTimeZone;
use GlpiPlugin\Dockerinventory\Version\ImageAge;
use PHPUnit\Framework\TestCase;

/**
 * #91 : âge d'une image d'après sa date de construction déjà relevée (WUD, hôte Docker, Harbor).
 */
final class ImageAgeTest extends TestCase
{
    private static function local(string $iso): string
    {
        return (new DateTimeImmutable($iso))
            ->setTimezone(new DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }

    private static function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-12-07T12:00:00Z');
    }

    public function testFromIso(): void
    {
        $this->assertSame(self::local('2026-10-01T08:00:00Z'), ImageAge::fromIso('2026-10-01T08:00:00.000Z'));
        $this->assertSame(self::local('2026-10-01T06:00:00Z'), ImageAge::fromIso('2026-10-01T08:00:00+02:00'));
        // Date inconnue de Go (« zéro ») ou de Docker, valeur illisible ou d'un autre type : null.
        $this->assertNull(ImageAge::fromIso('0001-01-01T00:00:00Z'));
        $this->assertNull(ImageAge::fromIso('1970-01-01T00:00:00Z'));
        $this->assertNull(ImageAge::fromIso('pas une date'));
        $this->assertNull(ImageAge::fromIso(''));
        $this->assertNull(ImageAge::fromIso(null));
        $this->assertNull(ImageAge::fromIso(['2026-10-01']));
        $this->assertNull(ImageAge::fromIso(1759305600));
    }

    public function testFromTimestamp(): void
    {
        $this->assertSame(self::local('2022-01-01T00:00:00Z'), ImageAge::fromTimestamp(1640995200));
        $this->assertSame(self::local('2022-01-01T00:00:00Z'), ImageAge::fromTimestamp('1640995200'));
        $this->assertNull(ImageAge::fromTimestamp(0));
        $this->assertNull(ImageAge::fromTimestamp(-1));
        $this->assertNull(ImageAge::fromTimestamp(null));
        $this->assertNull(ImageAge::fromTimestamp('2022-01-01'));
        $this->assertNull(ImageAge::fromTimestamp(1.5));
    }

    public function testDays(): void
    {
        $now = self::now();
        $this->assertSame(0, ImageAge::days(self::local('2026-12-07T08:00:00Z'), $now));
        $this->assertSame(1, ImageAge::days(self::local('2026-12-06T11:00:00Z'), $now));
        $this->assertSame(67, ImageAge::days(self::local('2026-10-01T08:00:00Z'), $now));
        // Horloge de l'hôte en avance : jamais d'âge négatif.
        $this->assertSame(0, ImageAge::days(self::local('2026-12-20T00:00:00Z'), $now));
        $this->assertNull(ImageAge::days(null, $now));
        $this->assertNull(ImageAge::days('', $now));
        $this->assertNull(ImageAge::days('pas une date', $now));
    }

    public function testFirstKnownSourceWins(): void
    {
        $old = self::local('2026-01-01T00:00:00Z');
        $recent = self::local('2026-12-01T00:00:00Z');

        $age = ImageAge::evaluate(
            [ImageAge::SOURCE_HARBOR => $old, ImageAge::SOURCE_DOCKER => $recent, ImageAge::SOURCE_WUD => null],
            90,
            self::now()
        );
        $this->assertSame(ImageAge::SOURCE_DOCKER, $age['source']);
        $this->assertSame($recent, $age['created']);
        $this->assertSame(6, $age['days']);
        $this->assertFalse($age['is_old']);

        $age = ImageAge::evaluate([ImageAge::SOURCE_HARBOR => $old], 90, self::now());
        $this->assertSame(ImageAge::SOURCE_HARBOR, $age['source']);
        $this->assertSame(340, $age['days']);
        $this->assertTrue($age['is_old']);
        $this->assertSame(90, $age['threshold']);

        $age = ImageAge::evaluate([ImageAge::SOURCE_WUD => $old, ImageAge::SOURCE_DOCKER => $recent], 90, self::now());
        $this->assertSame(ImageAge::SOURCE_WUD, $age['source']);
    }

    public function testThreshold(): void
    {
        $now = self::now();
        $ninety = $now->modify('-90 days')->setTimezone(new DateTimeZone(date_default_timezone_get()))
            ->format('Y-m-d H:i:s');
        $ninetyOne = $now->modify('-91 days')->setTimezone(new DateTimeZone(date_default_timezone_get()))
            ->format('Y-m-d H:i:s');

        // Ancienne au-delà du seuil, pas le jour même.
        $this->assertFalse(ImageAge::evaluate([ImageAge::SOURCE_WUD => $ninety], 90, $now)['is_old']);
        $this->assertTrue(ImageAge::evaluate([ImageAge::SOURCE_WUD => $ninetyOne], 90, $now)['is_old']);
        // Seuil 0 : jamais signalée, l'âge reste affiché.
        $age = ImageAge::evaluate([ImageAge::SOURCE_WUD => $ninetyOne], 0, $now);
        $this->assertFalse($age['is_old']);
        $this->assertSame(91, $age['days']);
    }

    public function testUnknownAgeIsNeverGuessed(): void
    {
        $age = ImageAge::evaluate(
            [ImageAge::SOURCE_WUD => null, ImageAge::SOURCE_DOCKER => '', ImageAge::SOURCE_HARBOR => 'illisible'],
            90,
            self::now()
        );
        $this->assertSame(
            ['created' => '', 'source' => '', 'days' => null, 'is_old' => false, 'threshold' => 90],
            $age
        );
        // Source inconnue : ignorée.
        $other = ImageAge::evaluate(['registre' => self::local('2020-01-01T00:00:00Z')], 90, self::now());
        $this->assertNull($other['days']);
    }
}

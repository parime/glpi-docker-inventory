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

use GlpiPlugin\Dockerinventory\SecretBinding;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Le secret enregistré reste lié à son serveur : comparaison des adresses.
 */
final class SecretBindingTest extends TestCase
{
    /**
     * @return array<string, array{0: string, 1: string, 2: bool}>
     */
    public static function addresses(): array
    {
        $saved = 'https://server.example.org';

        return [
            'same address'       => [$saved, $saved, true],
            'letter case'        => [$saved, 'HTTPS://Server.Example.org', true],
            'default port'       => [$saved, 'https://server.example.org:443', true],
            'final dot'          => [$saved, 'https://server.example.org./', true],
            'other path'         => [$saved, 'https://server.example.org/base', true],
            'default http port'  => ['http://server.example.org', 'http://server.example.org:80/', true],
            'IPv6'               => ['https://[2001:db8::1]:8443', 'https://[2001:DB8::1]:8443/', true],
            'other host'         => [$saved, 'https://other.example.org', false],
            'longer host'        => [$saved, 'https://server.example.org.example.net', false],
            'other port'         => [$saved, 'https://server.example.org:8443', false],
            'other protocol'     => [$saved, 'http://server.example.org', false],
            'other IPv6'         => ['https://[2001:db8::1]', 'https://[2001:db8::2]', false],
            'user in address'    => [$saved, 'https://server.example.org@other.example.org', false],
            'no saved address'   => ['', $saved, false],
            'address removed'    => [$saved, '', false],
            'both empty'         => ['', '', false],
            'unreadable, same'   => ['https://sérveur.example.org', ' https://sérveur.example.org ', true],
            'unreadable, other'  => ['https://sérveur.example.org', 'https://sérveur.example.net', false],
            'unreadable, both'   => ['http://', 'https://', false],
            'other scheme'       => ['ftp://server.example.org', 'ftp://server.example.org/a', false],
        ];
    }

    #[DataProvider('addresses')]
    public function testSameServer(string $saved, string $new, bool $expected): void
    {
        self::assertSame($expected, SecretBinding::sameServer($saved, $new));
        self::assertSame($expected, SecretBinding::sameServer($new, $saved));
    }
}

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

use GlpiPlugin\Dockerinventory\Nuclei\ServiceLinker;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Rattachement d'un constat Nuclei à un service (#74) : route, port publié, hôte seul ou rien.
 */
final class NucleiServiceLinkerTest extends TestCase
{
    /** @return list<array{service: int, kind: string, hosts: list<string>, port: int, path: string}> */
    private static function endpoints(): array
    {
        $route = static fn (int $id, string $host, string $path = ''): array => [
            'service' => $id, 'kind' => ServiceLinker::KIND_ROUTE, 'hosts' => $host === '' ? [] : [$host], 'port' => 0,
            'path' => $path,
        ];
        $port = static fn (int $id, int $number): array => [
            'service' => $id, 'kind' => ServiceLinker::KIND_PORT, 'hosts' => ['srv1.example.com', '192.0.2.10'],
            'port' => $number, 'path' => '',
        ];

        return [
            $route(1, 'app.example.com', '/'), $route(2, 'app.example.com', '/api'), $route(3, '*.apps.example.com'),
            $route(4, 'double.example.com'), $route(5, 'double.example.com'), $route(6, ''),
            $port(7, 443), $port(8, 9100),
        ];
    }

    /** @return iterable<string, array{array<string, mixed>, array<int, string>}> */
    public static function findings(): iterable
    {
        yield 'route' => [['host' => 'app.example.com', 'path' => '/apix'], [1 => 'route']];
        yield 'chemin le plus précis' => [['host' => 'app.example.com', 'path' => '/api/v1'], [2 => 'route']];
        yield 'joker, un niveau' => [['host' => 'a.apps.example.com'], [3 => 'route']];
        yield 'joker, deux niveaux' => [['host' => 'a.b.apps.example.com', 'ip' => ''], []];
        yield 'deux services à égalité' => [['host' => 'double.example.com'], [4 => 'route', 5 => 'route']];
        yield 'port publié, par nom' => [['host' => 'srv1.example.com', 'port' => 9100], [8 => 'port']];
        yield 'port publié, par adresse' => [['host' => 'inconnu.example.com'], [7 => 'port']];
        yield 'hôte connu, autre port web' => [['host' => 'app.example.com', 'port' => 8443], [1 => 'host']];
        yield 'hôte connu, autre protocole' => [['host' => 'app.example.com', 'port' => 22, 'type' => 'tcp'], []];
        yield 'rien' => [['host' => 'ailleurs.example.com', 'ip' => '198.51.100.7'], []];
    }

    /**
     * @param array<string, mixed> $finding
     * @param array<int, string> $expected
     */
    #[DataProvider('findings')]
    public function testLink(array $finding, array $expected): void
    {
        $this->assertSame($expected, ServiceLinker::link(
            $finding + ['ip' => '192.0.2.10', 'port' => 443, 'path' => '', 'type' => 'http'],
            self::endpoints()
        ));
    }
}

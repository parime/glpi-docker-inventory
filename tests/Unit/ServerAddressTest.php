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

use GlpiPlugin\Dockerinventory\Portainer\ServerAddress;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Adresse saisie en champs séparés (issue #143) : le serveur ajoute le schéma et contrôle l'hôte,
 * le port et le chemin.
 */
final class ServerAddressTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, string, bool, string}>
     */
    public static function validProvider(): iterable
    {
        yield 'nom seul' => ['harbor.exemple.test', '', '', false, 'https://harbor.exemple.test'];
        yield 'nom et port' => ['harbor.exemple.test', '8443', '', false, 'https://harbor.exemple.test:8443'];
        yield 'majuscules et espaces' => ['  Harbor.Exemple.TEST ', ' 443 ', '', false,
            'https://harbor.exemple.test:443'];
        yield 'IPv4' => ['192.0.2.10', '9443', '', false, 'https://192.0.2.10:9443'];
        yield 'IPv6 sans crochets' => ['2001:db8::1', '6443', '', false, 'https://[2001:db8::1]:6443'];
        yield 'IPv6 avec crochets' => ['[2001:db8::1]', '', '', false, 'https://[2001:db8::1]'];
        yield 'nom interne avec souligné' => ['wud_app', '3000', '', true, 'http://wud_app:3000'];
        yield 'http choisi' => ['portainer.exemple.test', '9000', '', true, 'http://portainer.exemple.test:9000'];
        yield 'chemin de base' => ['rancher.exemple.test', '', 'k8s/clusters/c-ab12/', false,
            'https://rancher.exemple.test/k8s/clusters/c-ab12'];
        yield 'https:// collé toléré' => ['https://harbor.exemple.test/', '', '', false, 'https://harbor.exemple.test'];
        yield 'port dans le nom' => ['harbor.exemple.test:8443', '', '', false, 'https://harbor.exemple.test:8443'];
        yield 'chemin dans le nom' => ['portainer.exemple.test/portainer', '', '', false,
            'https://portainer.exemple.test/portainer'];
        yield 'port 0 : défaut' => ['harbor.exemple.test', '0', '', false, 'https://harbor.exemple.test'];
    }

    #[DataProvider('validProvider')]
    public function testComposeBuildsUrl(string $host, string $port, string $path, bool $http, string $url): void
    {
        $result = ServerAddress::compose($host, $port, $path, $http);

        $this->assertIsArray($result);
        $this->assertSame($url, $result['url']);
    }

    public function testComposeReturnsNormalizedFields(): void
    {
        $this->assertSame(
            ['url' => 'https://[2001:db8::1]:8443/api', 'host' => '2001:db8::1', 'port' => 8443, 'base_path' => '/api'],
            ServerAddress::compose('[2001:db8::1]:8443', '', '/api/', false)
        );
    }

    /**
     * @return iterable<string, array{string, string, string, string}>
     */
    public static function invalidProvider(): iterable
    {
        yield 'vide' => ['', '', '', ServerAddress::ERROR_HOST];
        yield 'autre schéma' => ['ftp://harbor.exemple.test', '', '', ServerAddress::ERROR_HOST];
        yield 'identifiants' => ['admin:secret@harbor.exemple.test', '', '', ServerAddress::ERROR_HOST];
        yield 'espace' => ['harbor exemple.test', '', '', ServerAddress::ERROR_HOST];
        yield 'requête' => ['harbor.exemple.test?x=1', '', '', ServerAddress::ERROR_HOST];
        yield 'IPv4 hors plage' => ['999.0.2.10', '', '', ServerAddress::ERROR_HOST];
        yield 'IPv6 invalide' => ['[2001:db8::zz]', '', '', ServerAddress::ERROR_HOST];
        yield 'étiquette trop longue' => [str_repeat('a', 64) . '.exemple.test', '', '', ServerAddress::ERROR_HOST];
        yield 'tiret en tête' => ['-harbor.exemple.test', '', '', ServerAddress::ERROR_HOST];
        yield 'chemin en double' => ['harbor.exemple.test/a', '', '/b', ServerAddress::ERROR_HOST];
        yield 'port en double' => ['harbor.exemple.test:8443', '443', '', ServerAddress::ERROR_PORT];
        yield 'port trop grand' => ['harbor.exemple.test', '65536', '', ServerAddress::ERROR_PORT];
        yield 'port négatif' => ['harbor.exemple.test', '-1', '', ServerAddress::ERROR_PORT];
        yield 'port non numérique' => ['harbor.exemple.test', '44a', '', ServerAddress::ERROR_PORT];
        yield 'chemin remontant' => ['harbor.exemple.test', '', '/a/../b', ServerAddress::ERROR_PATH];
        yield 'chemin avec requête' => ['harbor.exemple.test', '', '/a?b=1', ServerAddress::ERROR_PATH];
        yield 'chemin avec URL' => ['harbor.exemple.test', '', '/https://x', ServerAddress::ERROR_PATH];
        yield 'chemin trop long' => ['harbor.exemple.test', '', str_repeat('a', 201), ServerAddress::ERROR_PATH];
    }

    #[DataProvider('invalidProvider')]
    public function testComposeRefuses(string $host, string $port, string $path, string $error): void
    {
        $this->assertSame($error, ServerAddress::compose($host, $port, $path, false));
    }

    /**
     * @return iterable<string, array{string, array{host: string, port: int, base_path: string, http: bool}|null}>
     */
    public static function splitProvider(): iterable
    {
        yield 'https avec port' => ['https://harbor.exemple.test:8443',
            ['host' => 'harbor.exemple.test', 'port' => 8443, 'base_path' => '', 'http' => false]];
        yield 'http avec chemin' => ['http://Portainer.exemple.test/portainer/',
            ['host' => 'portainer.exemple.test', 'port' => 0, 'base_path' => '/portainer', 'http' => true]];
        yield 'IPv6' => ['https://[2001:db8::1]:6443',
            ['host' => '2001:db8::1', 'port' => 6443, 'base_path' => '', 'http' => false]];
        yield 'sans schéma' => ['harbor.exemple.test', null];
        yield 'autre schéma' => ['ftp://harbor.exemple.test', null];
        yield 'vide' => ['', null];
    }

    /**
     * @param array{host: string, port: int, base_path: string, http: bool}|null $expected
     */
    #[DataProvider('splitProvider')]
    public function testSplit(string $url, ?array $expected): void
    {
        $this->assertSame($expected, ServerAddress::split($url));
    }

    public function testSplitThenBuildGivesTheSameAddress(): void
    {
        $urls = ['https://harbor.exemple.test:8443', 'http://wud.exemple.test:3000/wud', 'https://[2001:db8::1]'];
        foreach ($urls as $url) {
            $parts = ServerAddress::split($url);
            $this->assertNotNull($parts);
            $built = ServerAddress::build($parts['host'], $parts['port'], $parts['base_path'], $parts['http']);
            $this->assertSame($url, $built);
        }
    }
}

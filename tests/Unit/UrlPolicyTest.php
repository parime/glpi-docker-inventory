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

use GlpiPlugin\Dockerinventory\Portainer\UrlPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UrlPolicyTest extends TestCase
{
    /**
     * @return iterable<string, array{string, bool, string|null}>
     */
    public static function urlProvider(): iterable
    {
        yield 'https' => ['https://portainer.exemple.test:9443', false, null];
        yield 'https avec chemin' => ['https://outils.exemple.test/portainer', false, null];
        yield 'http refusé' => ['http://portainer.exemple.test:9000', false, UrlPolicy::ERROR_HTTPS_REQUIRED];
        yield 'http autorisé' => ['http://portainer.exemple.test:9000', true, null];
        yield 'identifiants' => ['https://admin:secret@portainer.exemple.test', false, UrlPolicy::ERROR_CREDENTIALS];
        yield 'requête' => ['https://portainer.exemple.test/?x=1', false, UrlPolicy::ERROR_INVALID];
        yield 'fragment' => ['https://portainer.exemple.test/#a', false, UrlPolicy::ERROR_INVALID];
        yield 'autre protocole' => ['ftp://portainer.exemple.test', true, UrlPolicy::ERROR_INVALID];
        yield 'sans protocole' => ['portainer.exemple.test', false, UrlPolicy::ERROR_INVALID];
        yield 'espace' => ['https://portainer.exemple .test', false, UrlPolicy::ERROR_INVALID];
        yield 'vide' => ['', false, UrlPolicy::ERROR_INVALID];
    }

    #[DataProvider('urlProvider')]
    public function testCheck(string $url, bool $allowHttp, ?string $expected): void
    {
        $this->assertSame($expected, UrlPolicy::check($url, $allowHttp));
    }

    public function testNormalizeRemovesSpacesAndTrailingSlash(): void
    {
        $this->assertSame('https://portainer.exemple.test', UrlPolicy::normalize('  https://portainer.exemple.test/ '));
    }

    /**
     * Issue #143 : adresse saisie en trois parties, sans URL complète dans la requête.
     *
     * @return iterable<string, array{string, string, string, string|null}>
     */
    public static function partsProvider(): iterable
    {
        yield 'nom seul' => ['https', 'harbor.exemple.test', '', 'https://harbor.exemple.test'];
        yield 'nom et port' => ['https', 'portainer.exemple.test', '9443', 'https://portainer.exemple.test:9443'];
        yield 'adresse IP' => ['https', '192.0.2.10', '4430', 'https://192.0.2.10:4430'];
        yield 'chemin' => ['https', 'outils.exemple.test/portainer/', '', 'https://outils.exemple.test/portainer'];
        yield 'chemin et port' => ['https', '192.0.2.10/registre', '8443', 'https://192.0.2.10:8443/registre'];
        yield 'port dans le nom' => ['https', 'wud.exemple.test:3000', '', 'https://wud.exemple.test:3000'];
        yield 'http' => ['http', 'wud.exemple.test', '3000', 'http://wud.exemple.test:3000'];
        yield 'protocole collé' => ['https', 'http://wud.exemple.test', '', 'http://wud.exemple.test'];
        yield 'IPv6' => ['https', '2001:db8::10', '9443', 'https://[2001:db8::10]:9443'];
        yield 'espaces' => [' https ', '  harbor.exemple.test/ ', ' 443 ', 'https://harbor.exemple.test:443'];
        yield 'nom vide' => ['https', '', '443', null];
        yield 'chemin sans nom' => ['https', '/registre', '', null];
        yield 'deux ports' => ['https', 'harbor.exemple.test:443', '8443', null];
        yield 'port hors limites' => ['https', 'harbor.exemple.test', '70000', null];
        yield 'port non numérique' => ['https', 'harbor.exemple.test', '44a', null];
        yield 'port zéro' => ['https', 'harbor.exemple.test', '0', null];
        yield 'autre protocole' => ['ftp', 'harbor.exemple.test', '', null];
        yield 'protocole inconnu collé' => ['https', 'ftp://harbor.exemple.test', '', null];
    }

    #[DataProvider('partsProvider')]
    public function testFromParts(string $scheme, string $address, string $port, ?string $expected): void
    {
        $this->assertSame($expected, UrlPolicy::fromParts($scheme, $address, $port));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function storedUrlProvider(): iterable
    {
        yield 'nom' => ['https://harbor.exemple.test'];
        yield 'port' => ['https://portainer.exemple.test:9443'];
        yield 'chemin' => ['https://outils.exemple.test/portainer'];
        yield 'http, port et chemin' => ['http://192.0.2.10:8080/traefik'];
        yield 'IPv6' => ['https://[2001:db8::10]:9443'];
    }

    #[DataProvider('storedUrlProvider')]
    public function testPartsRoundTrip(string $url): void
    {
        $parts = UrlPolicy::parts($url);
        $this->assertStringNotContainsString('://', $parts['address']);
        $this->assertSame($url, UrlPolicy::fromParts($parts['scheme'], $parts['address'], $parts['port']));
    }

    public function testPartsOfAnEmptyAddress(): void
    {
        $this->assertSame(['scheme' => 'https', 'address' => '', 'port' => ''], UrlPolicy::parts(''));
    }
}

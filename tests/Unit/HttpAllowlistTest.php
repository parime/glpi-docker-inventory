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

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\UrlNotAllowedException;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleException;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerContext;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Traefik\TraefikException;
use GlpiPlugin\Dockerinventory\Wud\WudException;
use PHPUnit\Framework\TestCase;

/**
 * Liste des adresses autorisées de GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST, Toolbox::isUrlSafe()) :
 * toute requête sortante du plugin la respecte, avant tout accès réseau, sur le protocole, l'hôte,
 * le chemin et la requête. Le port et les identifiants ne lui sont pas soumis (connecteurs existants
 * sur un port explicite). Adresses fictives (domaine réservé .test) : aucune résolution DNS ni
 * connexion. GLPI 12 a retiré la liste : rien n'est refusé à ce niveau (le client du cœur contrôle
 * les réseaux privés).
 */
final class HttpAllowlistTest extends TestCase
{
    /** Seul hôte d'une liste restreinte fictive, comme l'écrirait un administrateur. */
    private const ONLY = ['#^https://only\.example\.test(/.*)?$#'];
    private const REFUSED = 'https://other.example.test:2376/x';

    private function requireGlpi11(): void
    {
        if (class_exists(\Glpi\Toolbox\HttpClient::class)) {
            $this->markTestSkipped('GLPI 12 : liste GLPI_SERVERSIDE_URL_ALLOWLIST retirée du cœur.');
        }
    }

    public function testNormalizedAddressHasNoPortNorCredentials(): void
    {
        $this->assertSame(
            'https://allowlist.example.test/x?a=1',
            Http::normalizeForAllowlist('https://user:secret@allowlist.example.test:2376/x?a=1#f')
        );
        $this->assertSame('http://[2001:db8::1]/v2/', Http::normalizeForAllowlist('http://[2001:db8::1]:5000/v2/'));
        $this->assertSame(
            'https://allowlist.example.test',
            Http::normalizeForAllowlist('https://allowlist.example.test')
        );
        $this->assertSame('pas une adresse', Http::normalizeForAllowlist('pas une adresse'));
    }

    public function testDefaultListAcceptsAnExplicitPort(): void
    {
        $this->assertTrue(Http::isAllowedByGlpi('https://allowlist.example.test:2376/x'));
        $this->assertTrue(Http::isAllowedByGlpi('https://portainer.example.test:9443/api/endpoints?limit=50'));
        Http::assertAllowedByGlpi('https://allowlist.example.test:6443/api', ['limit' => 50, 'name' => 'web app']);
    }

    public function testCustomListRefusesAnotherHostWithOrWithoutPort(): void
    {
        $this->requireGlpi11();
        $this->assertTrue(Http::isAllowedByGlpi('https://only.example.test/x', self::ONLY));
        $this->assertTrue(Http::isAllowedByGlpi('https://only.example.test:9443/x', self::ONLY));
        $this->assertFalse(Http::isAllowedByGlpi('https://other.example.test/x', self::ONLY));
        $this->assertFalse(Http::isAllowedByGlpi(self::REFUSED, self::ONLY));
        $this->assertFalse(Http::isAllowedByGlpi('http://only.example.test/x', self::ONLY));
        // Hôte de la liste placé en identifiants : c'est l'hôte réel qui est contrôlé.
        $this->assertFalse(Http::isAllowedByGlpi('https://only.example.test@other.example.test/x', self::ONLY));
    }

    public function testDefaultListRefusesAnotherScheme(): void
    {
        $this->requireGlpi11();
        $this->assertFalse(Http::isAllowedByGlpi('ftp://allowlist.example.test/x'));
    }

    public function testGetRefusesBeforeAnyNetworkAccess(): void
    {
        $this->requireGlpi11();
        $this->expectException(UrlNotAllowedException::class);
        $this->expectExceptionMessage(Http::URL_NOT_ALLOWED);
        Http::get('gopher://allowlist.example.test/x', ['page' => 1], [], PortainerContext::class, 1);
    }

    public function testResponseRefusesBeforeAnyNetworkAccess(): void
    {
        $this->requireGlpi11();
        $this->expectException(UrlNotAllowedException::class);
        Http::response('file:///etc/hostname', [], 1);
    }

    public function testRealClientReportsTheStableCode(): void
    {
        $this->requireGlpi11();
        try {
            (new PortainerClient('ftp://portainer.example.test', 'cle-fictive'))->endpoints();
            $this->fail('Adresse hors de la liste de GLPI acceptée.');
        } catch (PortainerException $e) {
            $this->assertSame(PortainerException::URL_NOT_ALLOWED, $e->getMessage());
        }
    }


    public function testEverySourceMapsTheRefusalToItsCode(): void
    {
        $refusal = new UrlNotAllowedException();
        $this->assertSame(Http::URL_NOT_ALLOWED, PortainerException::fromThrowable($refusal)->getMessage());
        $this->assertSame(Http::URL_NOT_ALLOWED, KubernetesException::fromThrowable($refusal)->getMessage());
        $this->assertSame(Http::URL_NOT_ALLOWED, LifecycleException::fromThrowable($refusal)->getMessage());
        $this->assertSame(Http::URL_NOT_ALLOWED, RegistryException::fromThrowable($refusal)->getMessage());
        $this->assertSame(Http::URL_NOT_ALLOWED, TraefikException::fromThrowable($refusal)->getMessage());
        $this->assertSame(Http::URL_NOT_ALLOWED, WudException::fromThrowable($refusal)->getMessage());
    }

    public function testRefusalHasAMessageEverywhereItIsShown(): void
    {
        $this->assertArrayHasKey(Http::URL_NOT_ALLOWED, Connection::errorLabels());
        $this->assertArrayHasKey(Http::URL_NOT_ALLOWED, LifecycleProduct::errorLabels());
        $this->assertArrayHasKey(Http::URL_NOT_ALLOWED, ExploitSignal::errorLabels());
        $this->assertNotSame(Http::URL_NOT_ALLOWED, Http::urlNotAllowedLabel());
    }
}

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
 * toute requête sortante du plugin la respecte, avant tout accès réseau. La liste par défaut du
 * cœur refuse un port explicite et des identifiants dans l'adresse : ces adresses fictives
 * (domaine réservé .test) sont donc refusées sans résolution DNS ni connexion. GLPI 12 a retiré
 * la liste : rien n'est refusé à ce niveau (le client du cœur contrôle les réseaux privés).
 */
final class HttpAllowlistTest extends TestCase
{
    private const REFUSED = 'https://allowlist.example.test:8443/x';
    private const ACCEPTED = 'https://allowlist.example.test/x';

    private static function glpi12(): bool
    {
        return class_exists(\Glpi\Toolbox\HttpClient::class);
    }

    private function requireGlpi11(): void
    {
        if (self::glpi12()) {
            $this->markTestSkipped('GLPI 12 : liste GLPI_SERVERSIDE_URL_ALLOWLIST retirée du cœur.');
        }
    }

    public function testDefaultAllowlistDecision(): void
    {
        $this->assertTrue(Http::isAllowedByGlpi(self::ACCEPTED));
        $this->assertSame(self::glpi12(), Http::isAllowedByGlpi(self::REFUSED));
        $this->assertSame(self::glpi12(), Http::isAllowedByGlpi('https://user:secret@allowlist.example.test/x'));
    }

    public function testQueryIsPartOfTheCheckedAddress(): void
    {
        Http::assertAllowedByGlpi(self::ACCEPTED, ['limit' => 50, 'name' => 'web app']);
        $this->addToAssertionCount(1);
    }

    public function testGetRefusesBeforeAnyNetworkAccess(): void
    {
        $this->requireGlpi11();
        $this->expectException(UrlNotAllowedException::class);
        $this->expectExceptionMessage(Http::URL_NOT_ALLOWED);
        Http::get(self::REFUSED, ['page' => 1], [], PortainerContext::class, 1);
    }

    public function testResponseRefusesBeforeAnyNetworkAccess(): void
    {
        $this->requireGlpi11();
        $this->expectException(UrlNotAllowedException::class);
        Http::response(self::REFUSED, [], 1);
    }

    public function testRealClientReportsTheStableCode(): void
    {
        $this->requireGlpi11();
        try {
            (new PortainerClient('https://portainer.example.test:9443', 'cle-fictive'))->endpoints();
            $this->fail('Adresse avec un port acceptée malgré la liste de GLPI.');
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

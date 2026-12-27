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

use GlpiPlugin\Dockerinventory\Agent\AgentMapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Conteneurs Docker de l'inventaire de l'agent GLPI (#184) : valeurs enregistrées, rapprochements.
 */
final class AgentMapperTest extends TestCase
{
    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function states(): array
    {
        return [
            'en cours'         => ['running', 'running'],
            'casse'            => ['Running', 'running'],
            'arrêté (agent)'   => ['off', 'exited'],
            'arrêté (schéma)'  => ['shutdown', 'exited'],
            'en pause'         => ['paused', 'paused'],
            'inconnu'          => ['', ''],
        ];
    }

    #[DataProvider('states')]
    public function testState(string $vmState, string $expected): void
    {
        $this->assertSame($expected, AgentMapper::state($vmState));
    }

    public function testServiceValues(): void
    {
        $service = AgentMapper::service([
            'computers_id'  => 42,
            'computer_name' => 'srv-docker-01',
            'name'          => 'boutique-web',
            'uuid'          => 'A1B2C3D4E5F6',
            'state'         => 'running',
        ]);

        $this->assertSame('agent:42:boutique-web', $service['service_uid']);
        $this->assertSame('boutique-web', $service['name']);
        $this->assertSame(PortainerMapper::KIND_CONTAINER, $service['kind']);
        $this->assertSame('', $service['image']);
        $this->assertSame(1, $service['replicas']);
        $this->assertSame(1, $service['running_replicas']);
        $this->assertSame('running', $service['state']);
        $this->assertSame('a1b2c3d4e5f6', $service['container_uids']);
        $this->assertSame('boutique-web', $service['container_names']);

        $stopped = AgentMapper::service([
            'computers_id'  => 42,
            'computer_name' => 'srv-docker-01',
            'name'          => 'boutique-web',
            'uuid'          => 'ffffffffffff',
            'state'         => 'off',
        ]);
        // Recréé sous le même nom : même élément, même s'il a un nouvel identifiant Docker.
        $this->assertSame($service['service_uid'], $stopped['service_uid']);
        $this->assertSame(0, $stopped['running_replicas']);
        $this->assertSame('exited', $stopped['state']);
    }

    public function testLongNameKeepsAStableUidWithinTheColumn(): void
    {
        $name = str_repeat('conteneur-', 40);
        $uid = AgentMapper::serviceUid(7, $name);

        $this->assertLessThanOrEqual(255, strlen($uid));
        $this->assertSame($uid, AgentMapper::serviceUid(7, $name));
        $this->assertNotSame($uid, AgentMapper::serviceUid(8, $name));
    }

    public function testNodeIsAStandaloneHost(): void
    {
        $node = AgentMapper::node(42, 'srv-docker-01');

        $this->assertSame('agent:42', $node['node_uid']);
        $this->assertSame('srv-docker-01', $node['hostname']);
        $this->assertSame(PortainerMapper::ROLE_STANDALONE, $node['role']);
    }

    public function testIsKnownByAnotherSource(): void
    {
        $known = [
            'uids'  => ['a1b2c3d4e5f60000000000000000000000000000000000000000000000000000'],
            'names' => ['facturation-db'],
            'swarm' => ['boutique_web'],
        ];

        // Identifiant court de l'agent, identifiant complet de Portainer.
        $this->assertTrue(AgentMapper::isKnown('A1B2C3D4E5F6', 'autre-nom', $known));
        $this->assertTrue(AgentMapper::isKnown('', 'facturation-db', $known));
        // Tâche d'un service Swarm.
        $this->assertTrue(AgentMapper::isKnown('999999999999', 'boutique_web.1.abcdef', $known));
        $this->assertFalse(AgentMapper::isKnown('999999999999', 'boutique_webhook', $known));
        $this->assertFalse(AgentMapper::isKnown('', 'inconnu', ['uids' => [], 'names' => [], 'swarm' => []]));
    }

    public function testSplit(): void
    {
        $this->assertSame(['a', 'b'], AgentMapper::split('a, b'));
        $this->assertSame([], AgentMapper::split(''));
    }
}

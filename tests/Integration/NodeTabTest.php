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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

use Computer;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Service;
use PHPUnit\Framework\TestCase;

/**
 * Onglet « Services du nœud » des ordinateurs : nœud Swarm et hôte Docker autonome rattachés, avec
 * leurs services. Droits : onglet absent et contenu refusé sans le droit de lecture des services ;
 * services et ordinateurs d'une entité non active jamais montrés. Données fictives, connexion
 * inactive (aucune tâche automatique ne la lit).
 */
final class NodeTabTest extends TestCase
{
    private const ENDPOINT = 7;

    private string $suffix = '';

    /** @var array<string, mixed> */
    private array $profile = [];

    private int $entityA = 0;

    private int $entityB = 0;

    private int $connection = 0;

    private int $computerA = 0;

    private int $computerB = 0;

    /** @var array<string, int> Services par nom court (a, b, autonome). */
    private array $services = [];

    protected function setUp(): void
    {
        global $DB;

        $this->suffix = bin2hex(random_bytes(4));
        $this->profile = $_SESSION['glpiactiveprofile'];
        $entity = new \Entity();
        $this->entityA = (int) $entity->add(['name' => 'PHPUnit nœud A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) $entity->add(['name' => 'PHPUnit nœud B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->connection = (int) (new Connection())->add([
            'name'        => 'portainer-noeud-' . $this->suffix,
            'entities_id' => 0,
            'is_active'   => 0,
            'url'         => 'https://portainer-noeud.exemple.test:9443',
            'api_key'     => 'ptr_fictive_cle_noeud',
        ]);
        $this->computerA = (int) (new Computer())->add([
            'name' => 'noeud-a-' . $this->suffix, 'entities_id' => $this->entityA,
        ]);
        $this->computerB = (int) (new Computer())->add([
            'name' => 'noeud-b-' . $this->suffix, 'entities_id' => $this->entityB,
        ]);
        foreach (['a' => $this->entityA, 'b' => $this->entityB, 'autonome' => $this->entityA] as $name => $entityId) {
            $this->services[$name] = (int) (new Service())->add([
                'name'                                  => 'service-' . $name . '-' . $this->suffix,
                'service_uid'                           => $name . '-' . $this->suffix,
                'entities_id'                           => $entityId,
                'plugin_dockerinventory_connections_id' => $this->connection,
                'endpoint_uid'                          => $name === 'autonome' ? self::ENDPOINT : 0,
                'image'                                 => 'nginx',
            ]);
        }
        foreach ([$this->connection, $this->computerA, $this->computerB, ...array_values($this->services)] as $id) {
            $this->assertGreaterThan(0, $id);
        }
        $DB->insert(Node::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->connection,
            'node_uid'                              => 'swarm-' . $this->suffix,
            'hostname'                              => 'noeud-a-' . $this->suffix,
            'role'                                  => 'worker',
            'state'                                 => 'ready',
            'availability'                          => 'active',
            'computers_id'                          => $this->computerA,
            'last_seen'                             => '2026-03-01 09:00:00',
        ]);
        $swarmNode = (int) $DB->insertId();
        foreach (['a', 'b'] as $name) {
            $DB->insert('glpi_plugin_dockerinventory_services_nodes', [
                'plugin_dockerinventory_services_id' => $this->services[$name],
                'plugin_dockerinventory_nodes_id'    => $swarmNode,
                'running_tasks'                      => 2,
            ]);
        }
        $DB->insert(Node::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->connection,
            'endpoint_uid'                          => self::ENDPOINT,
            'node_uid'                              => 'hote-' . $this->suffix,
            'hostname'                              => 'hote-a-' . $this->suffix,
            'role'                                  => PortainerMapper::ROLE_STANDALONE,
            'state'                                 => 'ready',
            'computers_id'                          => $this->computerA,
            'last_seen'                             => '2026-03-01 09:00:00',
        ]);
    }

    protected function tearDown(): void
    {
        global $DB;

        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        $DB->delete('glpi_plugin_dockerinventory_services_nodes', [
            'plugin_dockerinventory_services_id' => array_values($this->services) ?: [0],
        ]);
        $DB->delete(Node::getTable(), ['plugin_dockerinventory_connections_id' => $this->connection]);
        foreach ($this->services as $id) {
            (new Service())->delete(['id' => $id], true);
        }
        foreach ([$this->computerA, $this->computerB] as $id) {
            (new Computer())->delete(['id' => $id], true);
        }
        (new Connection())->delete(['id' => $this->connection], true);
        foreach ([$this->entityA, $this->entityB] as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
    }

    private function computer(int $id): Computer
    {
        $computer = new Computer();
        $this->assertTrue($computer->getFromDB($id));

        return $computer;
    }

    /** @param-out bool $shown */
    private function render(Computer $computer, ?bool &$shown = null): string
    {
        ob_start();
        try {
            $shown = Node::displayTabContentForItem($computer);
        } finally {
            $output = (string) ob_get_clean();
        }

        return $output;
    }

    public function testTabOnlyOnSavedComputersForServiceReaders(): void
    {
        $node = new Node();
        $this->assertSame('', $node->getTabNameForItem(new Computer()));
        $service = new Service();
        $this->assertTrue($service->getFromDB($this->services['a']));
        $this->assertSame('', $node->getTabNameForItem($service));
        $this->assertNotSame('', $node->getTabNameForItem($this->computer($this->computerA)));

        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->assertSame('', $node->getTabNameForItem($this->computer($this->computerA)));
    }

    public function testContentRefusedWithoutServiceReadRight(): void
    {
        $computer = $this->computer($this->computerA);
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;

        $output = $this->render($computer, $shown);

        $this->assertFalse($shown);
        $this->assertSame('', $output);
    }

    public function testSwarmNodeAndStandaloneHostListTheirServices(): void
    {
        $output = $this->render($this->computer($this->computerA), $shown);

        $this->assertTrue($shown);
        $this->assertStringContainsString('noeud-a-' . $this->suffix, $output);
        $this->assertStringContainsString('hote-a-' . $this->suffix, $output);
        foreach (['a', 'b', 'autonome'] as $name) {
            $this->assertStringContainsString('service-' . $name . '-' . $this->suffix, $output);
        }
    }

    public function testServicesOfAnInactiveEntityAreNeverShown(): void
    {
        \Session::changeActiveEntities($this->entityA, false);

        $output = $this->render($this->computer($this->computerA), $shown);

        $this->assertTrue($shown);
        $this->assertStringContainsString('service-a-' . $this->suffix, $output);
        $this->assertStringContainsString('service-autonome-' . $this->suffix, $output);
        $this->assertStringNotContainsString('service-b-' . $this->suffix, $output);
    }

    public function testComputerOfAnotherEntityIsNotLinked(): void
    {
        $row = ['hostname' => 'noeud-b', 'computers_id' => $this->computerB, 'running_tasks' => '3'];

        $visible = Node::present($row);
        $this->assertSame('noeud-b-' . $this->suffix, $visible['computer']['name'] ?? null);
        $this->assertSame(3, $visible['running_tasks']);

        \Session::changeActiveEntities($this->entityA, false);
        $this->assertNull(Node::present($row)['computer']);
        $this->assertNull(Node::present(['computers_id' => 0])['computer']);
    }
}

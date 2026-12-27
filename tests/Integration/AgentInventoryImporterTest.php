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
use Config;
use GlpiPlugin\Dockerinventory\Agent\AgentInventoryImporter;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use GlpiPlugin\Dockerinventory\Service;
use ItemVirtualMachine;
use PHPUnit\Framework\TestCase;
use VirtualMachineState;
use VirtualMachineType;

/**
 * Source « Inventaire de l'agent GLPI » (#184) contre la vraie base GLPI : machines virtuelles de
 * type « docker » rangées comme le fait l'inventaire natif (glpi_itemvirtualmachines). Données
 * fictives ; assertions sur des codes et des valeurs, jamais sur des libellés traduits.
 */
final class AgentInventoryImporterTest extends TestCase
{
    private int $entityId = 0;

    private int $otherEntityId = 0;

    private int $connectionId = 0;

    private int $portainerId = 0;

    /** @var array<string, int> */
    private array $computers = [];

    /** @var array<string, int> Machines virtuelles par nom de conteneur. */
    private array $vms = [];

    private int $typeId = 0;

    private int $runningId = 0;

    private int $offId = 0;

    /** @var list<array{0: class-string<\CommonDBTM>, 1: int}> Intitulés créés par le test. */
    private array $dropdowns = [];

    /** @var array<string, mixed> */
    private array $inventoryConfig = [];

    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(4));
        $this->inventoryConfig = Config::getConfigurationValues('inventory', ['import_vm']);
        Config::setConfigurationValues('inventory', ['import_vm' => 1]);
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit Agent ' . $suffix, 'entities_id' => 0]);
        $this->otherEntityId = (int) (new \Entity())->add([
            'name'        => 'PHPUnit Agent autre ' . $suffix,
            'entities_id' => 0,
        ]);
        \Session::changeActiveEntities(0, true);
        $this->typeId = $this->dropdown(VirtualMachineType::class, 'docker');
        $this->runningId = $this->dropdown(VirtualMachineState::class, 'running');
        $this->offId = $this->dropdown(VirtualMachineState::class, 'off');

        foreach (
            [
                'hote-a' => $this->entityId,
                'hote-b' => $this->entityId,
                'hote-autre' => $this->otherEntityId,
            ] as $name => $entity
        ) {
            $this->computers[$name] = (int) (new Computer())->add([
                'name'        => $name . '-' . $suffix,
                'entities_id' => $entity,
            ]);
        }
        $this->connectionId = (int) (new Connection())->add([
            'name'        => 'Agent PHPUnit ' . $suffix,
            'type'        => Connection::TYPE_AGENT,
            'entities_id' => $this->entityId,
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
    }

    protected function tearDown(): void
    {
        global $DB;

        Config::setConfigurationValues('inventory', ['import_vm' => (int) ($this->inventoryConfig['import_vm'] ?? 1)]);
        foreach ([$this->connectionId, $this->portainerId] as $connectionId) {
            if ($connectionId === 0) {
                continue;
            }
            $ids = array_column(iterator_to_array($DB->request(['SELECT' => ['id'], 'FROM' => Service::getTable(),
                'WHERE' => ['plugin_dockerinventory_connections_id' => $connectionId]]), false), 'id');
            if ($ids !== []) {
                $DB->delete(InventoryStore::PLACEMENT_TABLE, ['plugin_dockerinventory_services_id' => $ids]);
            }
            $DB->delete(Service::getTable(), ['plugin_dockerinventory_connections_id' => $connectionId]);
            $DB->delete(Node::getTable(), ['plugin_dockerinventory_connections_id' => $connectionId]);
            (new Connection())->delete(['id' => $connectionId], true);
        }
        $DB->delete(ItemVirtualMachine::getTable(), [
            'itemtype' => Computer::class,
            'items_id' => array_values($this->computers),
        ]);
        foreach ($this->computers as $id) {
            (new Computer())->delete(['id' => $id], true);
        }
        foreach (array_reverse($this->dropdowns) as [$itemtype, $id]) {
            (new $itemtype())->delete(['id' => $id], true);
        }
        foreach ([$this->entityId, $this->otherEntityId] as $entityId) {
            (new \Entity())->delete(['id' => $entityId], true);
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    /**
     * @param class-string<\CommonDBTM> $itemtype
     */
    private function dropdown(string $itemtype, string $name): int
    {
        global $DB;

        $row = $DB->request(['SELECT' => ['id'], 'FROM' => $itemtype::getTable(), 'WHERE' => ['name' => $name],
            'LIMIT' => 1])->current();
        if (is_array($row)) {
            return (int) $row['id'];
        }
        $id = (int) (new $itemtype())->add(['name' => $name]);
        $this->dropdowns[] = [$itemtype, $id];

        return $id;
    }

    private function vm(string $host, string $name, string $uuid, bool $running = true, int $typeId = 0): void
    {
        $this->vms[$name] = (int) (new ItemVirtualMachine())->add([
            'itemtype'                => Computer::class,
            'items_id'                => $this->computers[$host],
            'entities_id'             => $host === 'hote-autre' ? $this->otherEntityId : $this->entityId,
            'name'                    => $name,
            'uuid'                    => $uuid,
            'virtualmachinetypes_id'  => $typeId ?: $this->typeId,
            'virtualmachinestates_id' => $running ? $this->runningId : $this->offId,
            'is_dynamic'              => 1,
        ]);
    }

    private function connection(): Connection
    {
        $connection = new Connection();
        $connection->getFromDB($this->connectionId);

        return $connection;
    }

    /**
     * @return array<string, mixed>
     */
    private function import(): array
    {
        return (new AgentInventoryImporter())->import($this->connection());
    }

    /**
     * @return array<string, array<string, mixed>> Nom du conteneur => ligne.
     */
    private function services(): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request(['FROM' => Service::getTable(),
            'WHERE' => ['plugin_dockerinventory_connections_id' => $this->connectionId]]) as $row
        ) {
            $rows[(string) $row['name']] = $row;
        }

        return $rows;
    }

    public function testConnectionNeedsNeitherAddressNorSecret(): void
    {
        $connection = $this->connection();

        $this->assertTrue($connection->isAgent());
        $this->assertSame('', (string) $connection->fields['url']);
        $this->assertSame('', (string) $connection->fields['api_key']);
        $this->assertTrue($connection->update(['id' => $this->connectionId, 'url' => 'https://exemple.test',
            'api_key' => 'secret_fictif']));
        $connection->getFromDB($this->connectionId);
        $this->assertSame('', (string) $connection->fields['url']);
        $this->assertSame('', (string) $connection->fields['api_key']);
    }

    public function testImportCreatesHostsAndContainersOfTheEntityOnly(): void
    {
        global $DB;

        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->vm('hote-a', 'boutique-db', 'b1b2c3d4e5f6', false);
        $this->vm('hote-b', 'facturation', 'c1b2c3d4e5f6');
        $this->vm('hote-autre', 'hors-entite', 'd1b2c3d4e5f6');
        // Machine virtuelle d'un autre type : ignorée.
        $this->vm('hote-b', 'vm-kvm', 'e1b2c3d4e5f6', true, $this->dropdown(VirtualMachineType::class, 'kvm'));

        $report = $this->import();

        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(2, $report['hosts']);
        $this->assertSame(3, $report['services']);
        $this->assertSame(2, $report['running']);
        $services = $this->services();
        $names = array_keys($services);
        sort($names);
        $this->assertSame(['boutique-db', 'boutique-web', 'facturation'], $names);

        $web = $services['boutique-web'];
        $this->assertSame(PortainerMapper::KIND_CONTAINER, $web['kind']);
        $this->assertSame('running', $web['state']);
        $this->assertSame('a1b2c3d4e5f6', $web['container_uids']);
        $this->assertSame('', $web['image']);
        $this->assertSame($this->computers['hote-a'], (int) $web['endpoint_uid']);
        $this->assertSame('exited', $services['boutique-db']['state']);
        $this->assertSame(0, (int) $services['boutique-db']['running_replicas']);

        // Hôtes rattachés à leur ordinateur, sans rapprochement par le nom.
        $nodes = iterator_to_array($DB->request(['FROM' => Node::getTable(),
            'WHERE' => ['plugin_dockerinventory_connections_id' => $this->connectionId]]), false);
        $this->assertCount(2, $nodes);
        $linked = array_map('intval', array_column($nodes, 'computers_id'));
        sort($linked);
        $expected = [$this->computers['hote-a'], $this->computers['hote-b']];
        sort($expected);
        $this->assertSame($expected, $linked);
        $this->assertSame([PortainerMapper::ROLE_STANDALONE], array_values(array_unique(array_column($nodes, 'role'))));
        // Hôte affiché sur la fiche du service.
        $this->assertSame(1, countElementsInTable(
            InventoryStore::PLACEMENT_TABLE,
            ['plugin_dockerinventory_services_id' => (int) $web['id']]
        ));
    }

    public function testRecreatedContainerStaysTheSameAndVanishedOneIsRetiredThenRevived(): void
    {
        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->vm('hote-a', 'boutique-db', 'b1b2c3d4e5f6');
        $this->import();
        $before = $this->services();

        // Inventaire complet suivant : boutique-web recréé (nouvel identifiant), boutique-db disparu.
        (new ItemVirtualMachine())->update(['id' => $this->vms['boutique-web'], 'uuid' => 'f9f8f7f6f5f4']);
        (new ItemVirtualMachine())->delete(['id' => $this->vms['boutique-db']], true);
        $report = $this->import();

        $after = $this->services();
        $this->assertSame(1, $report['retired']);
        $this->assertSame((int) $before['boutique-web']['id'], (int) $after['boutique-web']['id']);
        $this->assertSame('f9f8f7f6f5f4', $after['boutique-web']['container_uids']);
        $this->assertSame(1, (int) $after['boutique-db']['is_retired']);

        $this->vm('hote-a', 'boutique-db', 'b1b2c3d4e5f6');
        $this->import();
        $this->assertSame(0, (int) $this->services()['boutique-db']['is_retired']);
    }

    public function testContainerKnownByAnotherSourceIsNotDuplicated(): void
    {
        global $DB;

        $this->portainerId = (int) (new Connection())->add([
            'name'        => 'Portainer agent PHPUnit',
            'type'        => Connection::TYPE_PORTAINER,
            'entities_id' => $this->entityId,
            'url'         => 'https://portainer.exemple.test',
            'api_key'     => 'cle_fictive_phpunit',
        ]);
        $DB->insert(Node::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->portainerId,
            'endpoint_uid'                          => 3,
            'node_uid'                              => 'moteur-fictif',
            'hostname'                              => 'hote-a',
            'role'                                  => PortainerMapper::ROLE_STANDALONE,
            'computers_id'                          => $this->computers['hote-a'],
            'is_retired'                            => 0,
        ]);
        $DB->insert(Service::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->portainerId,
            'service_uid'                           => 'container:3:boutique-web',
            'name'                                  => 'boutique-web',
            'entities_id'                           => $this->entityId,
            'endpoint_uid'                          => 3,
            'kind'                                  => PortainerMapper::KIND_CONTAINER,
            'container_uids'                        => 'a1b2c3d4e5f6' . str_repeat('0', 52),
            'container_names'                       => 'boutique-web',
            'is_retired'                            => 0,
        ]);
        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->vm('hote-a', 'boutique-db', 'b1b2c3d4e5f6');

        $report = $this->import();

        $this->assertSame(1, $report['duplicates']);
        $this->assertSame(['boutique-db'], array_keys($this->services()));
    }

    public function testComputersCreatedForContainersAreReportedNotChanged(): void
    {
        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->computers['vm-ordinateur'] = (int) (new Computer())->add([
            'name'        => 'boutique-web',
            'uuid'        => 'a1b2c3d4e5f6',
            'entities_id' => $this->entityId,
        ]);

        $report = $this->import();

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame(1, $report['vm_computers']);
        $this->assertContains(
            AgentInventoryImporter::WARNING_VM_COMPUTERS,
            array_column($report['warnings'], 'code')
        );
        $listed = AgentInventoryImporter::containerComputers($this->connection());
        $this->assertSame([$this->computers['vm-ordinateur']], array_column($listed, 'id'));
        // Rien n'est modifié : l'ordinateur reste actif.
        $computer = new Computer();
        $this->assertTrue($computer->getFromDB($this->computers['vm-ordinateur']));
        $this->assertSame(0, (int) $computer->fields['is_deleted']);
    }

    public function testDisabledVirtualMachineImportRetiresNothing(): void
    {
        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->import();
        (new ItemVirtualMachine())->delete(['id' => $this->vms['boutique-web']], true);
        Config::setConfigurationValues('inventory', ['import_vm' => 0]);

        $report = $this->import();

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame(0, $report['retired']);
        $this->assertContains(
            AgentInventoryImporter::WARNING_IMPORT_VM_OFF,
            array_column($report['warnings'], 'code')
        );
        $this->assertSame(0, (int) $this->services()['boutique-web']['is_retired']);
    }

    public function testTestCountsVisibleContainers(): void
    {
        $this->vm('hote-a', 'boutique-web', 'a1b2c3d4e5f6');
        $this->vm('hote-b', 'facturation', 'c1b2c3d4e5f6');

        $result = $this->connection()->testConnection();

        $this->assertTrue($result['ok']);
        $this->assertFalse($result['warning'] ?? false);
        $this->assertStringContainsString('2', $result['message']);
    }
}

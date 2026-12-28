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

use Appliance;
use Computer;
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleClient;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Platform\PlatformRules;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use GlpiPlugin\Dockerinventory\Ticket\PlatformTickets;
use ITILFollowup;
use PHPUnit\Framework\TestCase;
use Ticket;

/**
 * Plateforme (#201) contre la vraie base GLPI : import du faux Kubernetes avec des API retirées,
 * versions relevées, fin de support, décalage, ticket et suivi. Sources en mémoire, assertions sur
 * des codes et des valeurs (CI en anglais).
 */
final class PlatformTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $fixture;

    private int $entityId = 0;

    private int $connectionId = 0;

    /** @var list<array<string, mixed>> */
    private array $savedCache = [];

    /** @var array<string, mixed> */
    private array $savedSettings = [];

    protected function setUp(): void
    {
        global $DB;

        $this->savedSettings = Settings::get();
        foreach ($DB->request(['FROM' => LifecycleChecker::CACHE_TABLE]) as $row) {
            unset($row['id']);
            $this->savedCache[] = $row;
        }
        $DB->delete(LifecycleChecker::CACHE_TABLE, ['id' => ['>', 0]]);
        $this->fixture = KubernetesFixture::load();
        // Kubelet du second nœud en retard de quatre versions mineures sur le serveur 1.31.
        $this->fixture['nodes'][1]['status']['nodeInfo']['kubeletVersion'] = 'v1.27.3';
        $this->fixture['ingresses'][0]['metadata']['managedFields'] = [
            ['manager' => 'outil-fictif', 'apiVersion' => 'networking.k8s.io/v1beta1'],
        ];
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit plateforme ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->connectionId = (int) (new Connection())->add([
            'name'        => 'Cluster plateforme PHPUnit ' . $suffix,
            'type'        => Connection::TYPE_KUBERNETES,
            'entities_id' => $this->entityId,
            'url'         => 'https://kubernetes.exemple.test:6443/',
            'api_key'     => KubernetesFixture::TOKEN,
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
        Settings::save(true, 90);
        LifecycleChecker::reset();
    }

    protected function tearDown(): void
    {
        global $DB;

        $row = $DB->request(['FROM' => PlatformTickets::TABLE, 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->connectionId,
        ]])->current();
        if (is_array($row)) {
            (new Ticket())->delete(['id' => (int) $row['tickets_id']], true);
        }
        foreach (
            $DB->request(['SELECT' => ['appliances_id'], 'FROM' => InventoryStore::STACKS_TABLE,
            'WHERE' => ['plugin_dockerinventory_connections_id' => $this->connectionId]]) as $stack
        ) {
            (new Appliance())->delete(['id' => (int) $stack['appliances_id']], true);
        }
        foreach ([Service::getTable(), Node::getTable(), InventoryStore::STACKS_TABLE] as $table) {
            $DB->delete($table, ['plugin_dockerinventory_connections_id' => $this->connectionId]);
        }
        (new Connection())->delete(['id' => $this->connectionId], true);
        $DB->delete(LifecycleChecker::CACHE_TABLE, ['id' => ['>', 0]]);
        foreach ($this->savedCache as $cached) {
            $DB->insert(LifecycleChecker::CACHE_TABLE, $cached);
        }
        Settings::save((bool) $this->savedSettings['enabled'], (int) $this->savedSettings['warning_days']);
        (new \Entity())->delete(['id' => $this->entityId], true);
        LifecycleChecker::reset();
    }

    public function testImportLifecycleSkewAndDeprecatedApis(): void
    {
        $this->import();

        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->connectionId));
        $this->assertSame('v1.31.4', $connection->fields['k8s_server_version']);
        $migrations = PlatformInventory::migrations(true, $this->connectionId);
        $this->assertSame(['ingress'], array_column($migrations, 'kind'));
        $this->assertSame('1.22', $migrations[0]['removed_in']);
        $this->assertTrue($migrations[0]['removed']);

        $checker = $this->refreshed();
        $components = PlatformInventory::components($checker, true, $this->connectionId);
        $old = array_values(array_filter($components, static fn (array $c): bool => $c['version'] === 'v1.27.3'));
        $this->assertSame(PlatformRules::SKEW_TOO_OLD, $old[0]['skew']);
        $this->assertSame('unknown', $old[0]['eol']['status_code']);
        $server = array_values(array_filter($components, static fn (array $c): bool => $c['component'] === 'server'));
        $this->assertSame('eol', $server[0]['eol']['status_code']);
        $this->assertSame('1.31', $server[0]['eol']['cycle']);

        $evidence = Evidence::platform();
        $this->assertNotNull($evidence);
        $this->assertGreaterThanOrEqual(1, $evidence['skewed']);
        $this->assertGreaterThanOrEqual(1, $evidence['deprecated_apis']);

        // Liste illisible : les objets à migrer du dernier import sont gardés.
        $this->import(['ingresses' => 403]);
        $this->assertCount(1, PlatformInventory::migrations(true, $this->connectionId));
    }

    public function testTicketThenFollowupOnlyWhenTheSituationChanges(): void
    {
        global $DB;

        $this->import();
        // Cycles lus avant d'activer les tickets : la mise à jour les créerait elle-même.
        $checker = $this->refreshed();
        $DB->update(Connection::getTable(), ['ticket_eol_enabled' => 1], ['id' => $this->connectionId]);

        $this->assertSame(1, (new PlatformTickets($checker))->process()['created']);
        $this->assertSame(0, (new PlatformTickets($checker))->process()['created']);
        $row = $DB->request(['FROM' => PlatformTickets::TABLE, 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->connectionId,
        ]])->current();
        $ticket = new Ticket();
        $this->assertTrue($ticket->getFromDB((int) $row['tickets_id']));
        $this->assertSame($this->entityId, (int) $ticket->fields['entities_id']);
        $this->assertStringContainsString('v1.27.3', (string) $ticket->fields['content']);

        $DB->delete(PlatformInventory::MIGRATIONS_TABLE, [
            'plugin_dockerinventory_connections_id' => $this->connectionId,
        ]);
        $this->assertSame(1, (new PlatformTickets($checker))->process()['followups']);
        $this->assertSame(1, countElementsInTable(ITILFollowup::getTable(), [
            'itemtype' => Ticket::class,
            'items_id' => (int) $row['tickets_id'],
        ]));
    }

    public function testScreensRenderAndEscapeWhatTheClusterSays(): void
    {
        global $DB;

        $this->fixture['ingresses'][0]['metadata']['managedFields'][0]['manager'] = '<b>gestionnaire</b>';
        $computerId = (int) (new Computer())->add(['name' => 'k8s-node-02', 'entities_id' => $this->entityId]);
        $this->import();
        $checker = $this->refreshed();

        $components = PlatformInventory::components($checker, true, $this->connectionId);
        foreach ($components as $i => $component) {
            $components[$i]['hosts'] = PlatformInventory::hosts($this->connectionId, $component['nodes']);
        }
        $html = TemplateRenderer::getInstance()->render('@dockerinventory/_platform.html.twig', [
            'platform'        => $components,
            'migrations'      => PlatformInventory::migrations(true, $this->connectionId),
            'eol_enabled'     => true,
            'has_kubernetes'  => true,
            'skew_policy_url' => PlatformRules::SKEW_POLICY,
            'deprecation_url' => PlatformRules::DEPRECATION_GUIDE,
        ]);
        $this->assertStringContainsString('v1.27.3', $html);
        $this->assertStringContainsString('networking.k8s.io/v1beta1', $html);
        $this->assertStringContainsString('&lt;b&gt;gestionnaire', $html);
        $this->assertStringNotContainsString('<b>gestionnaire', $html);

        $computer = new Computer();
        $this->assertTrue($computer->getFromDB($computerId));
        ob_start();
        Node::displayTabContentForItem($computer);
        $tab = (string) ob_get_clean();
        $DB->delete(Computer::getTable(), ['id' => $computerId]);
        $this->assertStringContainsString('v1.27.3', $tab);
        $this->assertStringContainsString('ti-arrows-diff', $tab);
    }

    /**
     * @param array<string, int> $fail
     */
    private function import(array $fail = []): void
    {
        $fixture = $this->fixture;
        $importer = new KubernetesImporter(static fn (Connection $connection): KubernetesClient => new KubernetesClient(
            (string) $connection->fields['url'],
            KubernetesFixture::TOKEN,
            '',
            KubernetesFixture::transport($fixture, $fail)
        ));
        $connection = new Connection();
        $connection->getFromDB($this->connectionId);
        $importer->import($connection);
    }

    /**
     * Cycles fictifs : branche 1.31 de Kubernetes en fin de support, 1.27 absente.
     */
    private function refreshed(): LifecycleChecker
    {
        $checker = new LifecycleChecker(new LifecycleClient(
            'https://cycles.exemple.test/{product}',
            static fn (string $url): string => (string) json_encode(
                str_ends_with($url, '/kubernetes') ? [['cycle' => '1.31', 'eol' => '2020-01-01']] : []
            )
        ));
        $checker->refresh();
        LifecycleChecker::reset();

        return new LifecycleChecker();
    }
}

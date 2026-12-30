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
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Digest\DigestRules;
use GlpiPlugin\Dockerinventory\Digest\FactCollector;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxClient;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxException;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxImporter;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxInventory;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxMapper;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\ProxmoxFixture;
use PHPUnit\Framework\TestCase;

/**
 * Import des conteneurs LXC de Proxmox VE (#82) contre la vraie base GLPI, avec le jeu fictif du faux
 * Proxmox VE (tests/mock-proxmox) servi en mémoire. Jamais d'assertion sur un libellé traduit.
 */
final class ProxmoxImporterTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $data;

    private int $entityId = 0;

    private int $connectionId = 0;

    /** @var array<string, int> */
    private array $computers = [];

    private int $osId = 0;

    private int $versionId = 0;

    private bool $eolEnabled = false;

    /** @var array<string, mixed>|null */
    private ?array $cache = null;

    protected function setUp(): void
    {
        $this->data = ProxmoxFixture::load();
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit Proxmox ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        foreach (['pve-01', 'ct-web-01'] as $name) {
            $this->computers[$name] = (int) (new Computer())->add(['name' => $name, 'entities_id' => $this->entityId]);
        }
        $this->osId = (int) (new \OperatingSystem())->add(['name' => 'Debian GNU/Linux PHPUnit ' . $suffix]);
        $this->versionId = (int) (new \OperatingSystemVersion())->add(['name' => '10 (buster) ' . $suffix]);
        (new \Item_OperatingSystem())->add([
            'itemtype'                    => Computer::class,
            'items_id'                    => $this->computers['ct-web-01'],
            'operatingsystems_id'         => $this->osId,
            'operatingsystemversions_id'  => $this->versionId,
            'entities_id'                 => $this->entityId,
        ]);
        $this->connectionId = (int) (new Connection())->add([
            'name'        => 'Proxmox PHPUnit ' . $suffix,
            'type'        => Connection::TYPE_PROXMOX,
            'entities_id' => $this->entityId,
            'url'         => 'https://proxmox.exemple.test:8006',
            'username'    => ProxmoxFixture::TOKEN_ID,
            'api_key'     => ProxmoxFixture::SECRET,
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
        $this->eolEnabled = Settings::enabled();
    }

    protected function tearDown(): void
    {
        global $DB;

        $where = ['plugin_dockerinventory_connections_id' => $this->connectionId];
        $ids = array_column(array_values($this->services(true)), 'id');
        if ($ids !== []) {
            $DB->delete(InventoryStore::PLACEMENT_TABLE, ['plugin_dockerinventory_services_id' => $ids]);
        }
        $DB->delete(Service::getTable(), $where);
        $DB->delete(Node::getTable(), $where);
        if ($this->cache !== null) {
            $DB->delete(LifecycleChecker::CACHE_TABLE, ['product' => 'debian']);
            if ($this->cache !== []) {
                $DB->insert(LifecycleChecker::CACHE_TABLE, $this->cache);
            }
        }
        Settings::save($this->eolEnabled, Settings::DEFAULT_WARNING_DAYS);
        LifecycleChecker::reset();
        (new Connection())->delete(['id' => $this->connectionId], true);
        foreach ($this->computers as $id) {
            (new Computer())->delete(['id' => $id], true);
        }
        (new \OperatingSystem())->delete(['id' => $this->osId], true);
        (new \OperatingSystemVersion())->delete(['id' => $this->versionId], true);
        (new \Entity())->delete(['id' => $this->entityId], true);
        \Session::changeActiveEntities(0, true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    private function connection(): Connection
    {
        $connection = new Connection();
        $connection->getFromDB($this->connectionId);

        return $connection;
    }

    /**
     * @param array<string, int> $fail
     * @return array<string, mixed>
     */
    private function import(array $fail = []): array
    {
        $client = ProxmoxFixture::client($this->data, $fail);

        return (new ProxmoxImporter(static fn (): ProxmoxClient => $client))->import($this->connection());
    }

    /**
     * @return array<string, array<string, mixed>> Identifiant du service => ligne.
     */
    private function services(bool $all = false): array
    {
        global $DB;

        $rows = [];
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionId] + ($all ? [] : ['is_retired' => 0]);
        foreach ($DB->request(['FROM' => Service::getTable(), 'WHERE' => $where]) as $row) {
            $rows[(string) $row['service_uid']] = $row;
        }

        return $rows;
    }

    private function useDebianLifecycle(): void
    {
        global $DB;

        $where = ['product' => 'debian'];
        $current = $DB->request(['FROM' => LifecycleChecker::CACHE_TABLE, 'WHERE' => $where])->current();
        $this->cache = is_array($current) ? $current : [];
        $DB->delete(LifecycleChecker::CACHE_TABLE, $where);
        $DB->insert(LifecycleChecker::CACHE_TABLE, $where + [
            'cycles'       => (string) json_encode([
                ['cycle' => '10', 'codename' => 'buster', 'eol' => '2022-09-10', 'latest' => '10.13'],
            ]),
            'error'        => '',
            'date_checked' => '2026-01-01 00:00:00',
            'date_success' => '2026-01-01 00:00:00',
        ]);
        Settings::save(true, Settings::DEFAULT_WARNING_DAYS);
        LifecycleChecker::reset();
    }

    public function testImportReadsContainersNodesAndTemplates(): void
    {
        $report = $this->import();
        $this->assertSame([], $report['errors']);
        $this->assertSame([], $report['warnings']);
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame([2, 1, 4, 2, 1, 0, 2], [
            $report['nodes'], $report['linked_nodes'], $report['services'], $report['running'],
            $report['linked_containers'], $report['retired'], $report['templates'],
        ]);

        $services = $this->services();
        $web = $services['pve:101'];
        $this->assertSame(['ct-web-01', ProxmoxMapper::KIND, 'pve-01', '', 'vmbr0'], [
            $web['name'], $web['kind'], $web['endpoint_name'], $web['image'], $web['networks'],
        ]);
        $this->assertSame($this->entityId, (int) $web['entities_id']);
        $this->assertSame($this->computers['ct-web-01'], (int) $web['computers_id']);
        $this->assertSame(['debian', '10'], [$web['os_product'], $web['os_version']]);
        $this->assertSame('[]', $web['hardening']);
        $old = $services['pve:102'];
        $this->assertSame(['alpine', '', 0], [$old['os_name'], $old['os_product'], (int) $old['computers_id']]);
        $this->assertStringContainsString(HardeningMapper::LXC_PRIVILEGED, (string) $services['pve:102']['hardening']);
        $this->assertStringNotContainsString('secret_dans', (string) json_encode($services));
        $this->assertStringNotContainsString(ProxmoxFixture::SECRET, (string) json_encode($this->connection()->fields));

        // Second import : mêmes lignes, et date du premier arrêt vu gardée.
        $first = json_decode((string) $services['pve:102']['lxc'], true)['stopped_since'];
        $now = $_SESSION['glpi_currenttime'] ?? null;
        $_SESSION['glpi_currenttime'] = date('Y-m-d H:i:s', (int) strtotime($first . ' +40 days'));
        $this->import();
        $_SESSION['glpi_currenttime'] = $now;
        $again = $this->services();
        $this->assertSame(array_column($services, 'id', 'service_uid'), array_column($again, 'id', 'service_uid'));
        $this->assertSame($first, json_decode((string) $again['pve:102']['lxc'], true)['stopped_since']);
        $this->assertStringContainsString(
            HardeningMapper::LXC_STOPPED_ONBOOT,
            (string) $again['pve:102']['hardening']
        );
    }

    public function testMovedContainerStaysTheSameAndDeletedOneIsRetired(): void
    {
        $this->import();
        $before = $this->services();
        // 101 déplacé vers pve-02, 102 supprimé.
        $rows = $this->data['/nodes/pve-01/lxc'];
        $this->data['/nodes/pve-02/lxc'][] = $rows[0];
        $this->data['/nodes/pve-01/lxc'] = [$rows[2]];
        $this->data['/nodes/pve-02/lxc/101/config'] = $this->data['/nodes/pve-01/lxc/101/config'];
        $report = $this->import();

        $this->assertSame(1, $report['retired']);
        $this->assertSame([], $report['warnings']);
        $after = $this->services();
        $this->assertArrayNotHasKey('pve:102', $after);
        $this->assertSame($before['pve:101']['id'], $after['pve:101']['id']);
        $this->assertSame('pve-02', $after['pve:101']['endpoint_name']);
    }

    public function testNothingIsRetiredWhenANodeIsDownOrARightIsMissing(): void
    {
        $this->import();
        $full = $this->data;

        // Nœud hors ligne.
        $this->data['/nodes'][1]['status'] = 'offline';
        $report = $this->import();
        $this->assertSame([0, Connection::STATUS_WARNING], [$report['retired'], $report['status']]);
        $this->assertContains(ProxmoxImporter::WARNING_NODE_OFFLINE, array_column($report['warnings'], 'code'));
        $this->assertCount(4, $this->services());

        // Nœud en ligne, liste illisible.
        $this->data = $full;
        $report = $this->import(['/nodes/pve-02/lxc' => 595]);
        $this->assertSame([0, Connection::STATUS_PARTIAL], [$report['retired'], $report['status']]);
        $this->assertCount(4, $this->services());

        // Droit VM.Audit perdu : listes vides sans erreur, chaque conteneur est refusé (403).
        $this->data['/nodes/pve-01/lxc'] = [];
        $this->data['/nodes/pve-02/lxc'] = [];
        $report = $this->import(['/status/current' => 403]);
        $this->assertSame(0, $report['retired']);
        $this->assertContains(ProxmoxImporter::WARNING_HIDDEN, array_column($report['warnings'], 'code'));
        $this->assertCount(4, $this->services());

        // Serveur injoignable ou jeton refusé.
        $this->data = $full;
        $report = $this->import(['/version' => 401]);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(ProxmoxException::UNAUTHORIZED, $report['errors'][0]['code']);
        $this->assertCount(4, $this->services());
    }

    public function testUnreadableConfigurationKeepsThePreviousAnalysis(): void
    {
        $this->import();
        $before = $this->services();
        $report = $this->import(['/config' => 403, '/storage' => 403]);
        $this->assertEqualsCanonicalizing(
            [ProxmoxImporter::WARNING_CONFIG, ProxmoxImporter::WARNING_TEMPLATES],
            array_column($report['warnings'], 'code')
        );
        foreach ($this->services() as $uid => $row) {
            foreach (['hardening', 'lxc', 'networks', 'computers_id', 'os_version'] as $field) {
                $this->assertSame($before[$uid][$field], $row[$field], $uid . ' ' . $field);
            }
        }
        $this->assertCount(2, json_decode((string) $this->connection()->fields['pve_templates'], true));
    }

    public function testNoVisibleContainerIsAWarning(): void
    {
        $this->data['/nodes/pve-01/lxc'] = [];
        $this->data['/nodes/pve-02/lxc'] = [];
        $report = $this->import();
        $this->assertSame([ProxmoxImporter::WARNING_NO_CONTAINER], array_column($report['warnings'], 'code'));

        $test = ProxmoxImporter::test(ProxmoxFixture::client($this->data));
        $this->assertSame([true, true], [$test['ok'], $test['warning'] ?? false]);
    }

    public function testConnectionTest(): void
    {
        $test = ProxmoxImporter::test(ProxmoxFixture::client($this->data));
        $this->assertTrue($test['ok']);
        $this->assertArrayNotHasKey('warning', $test);
        $this->assertStringContainsString('9.0.3', $test['message']);

        $this->data['/nodes'][1]['status'] = 'offline';
        $test = ProxmoxImporter::test(ProxmoxFixture::client($this->data, ['/nodes/pve-01/lxc' => 500]));
        $this->assertTrue($test['warning'] ?? false);

        $test = ProxmoxImporter::test(ProxmoxFixture::client($this->data, ['/version' => 401]));
        $this->assertFalse($test['ok']);
        $this->assertSame(ProxmoxImporter::errorLabels()[ProxmoxException::UNAUTHORIZED], $test['message']);
    }

    public function testConnectionInputIsChecked(): void
    {
        $stored = $this->connection()->fields;
        $this->assertNotSame(ProxmoxFixture::SECRET, $stored['api_key']);
        $this->assertSame(ProxmoxFixture::SECRET, $this->connection()->getDecryptedApiKey());
        $this->assertInstanceOf(ProxmoxClient::class, $this->connection()->getProxmoxClient());

        $base = ['name' => 'x', 'type' => Connection::TYPE_PROXMOX, 'entities_id' => $this->entityId,
            'url' => 'https://proxmox.exemple.test:8006', 'username' => ProxmoxFixture::TOKEN_ID, 'api_key' => 'x'];
        $this->assertFalse((new Connection())->add(['api_key' => ''] + $base));
        $this->assertFalse((new Connection())->add(['username' => 'glpi@pve'] + $base));
        $this->assertFalse((new Connection())->add(array_diff_key($base, ['username' => 1])));
        $http = ['url' => 'http://proxmox.exemple.test', 'allow_http' => 1];
        $this->assertFalse((new Connection())->add($http + $base));
        $this->assertFalse((new Connection())->add(['ca_certificate' => 'pas un certificat'] + $base));

        // Autre serveur sans ressaisir le secret : refusé, rien n'est enregistré.
        $this->connection()->update(['id' => $this->connectionId, 'url' => 'https://autre.exemple.test:8006']);
        $this->assertSame($stored['url'], $this->connection()->fields['url']);
    }

    public function testEndOfSupport(): void
    {
        $this->import();
        $this->useDebianLifecycle();
        $this->assertContains('debian', LifecycleChecker::current()->productsInUse());
        \Session::changeActiveEntities($this->entityId, false);
        $rows = ProxmoxInventory::endOfSupport(LifecycleChecker::current());
        $mine = array_column($rows['containers'], null, 'name');
        $this->assertSame(CycleMatcher::STATUS_EOL, $mine['ct-web-01']['eol']['status_code']);
        // Version inconnue : jamais « maintenue ».
        $this->assertSame(CycleMatcher::STATUS_UNKNOWN, $mine['ct-ancien']['eol']['status_code']);
        $templates = array_column($rows['templates'], null, 'product');
        $this->assertSame(CycleMatcher::STATUS_EOL, $templates['debian']['eol']['status_code']);

        $facts = (new FactCollector([DigestRules::SECTION_EOL], [$this->entityId]))
            ->collect($this->entityId, '2026-01-01 00:00:00');
        $this->assertSame(['ct-web-01'], array_column($facts, 'service'));

        // Autre entité : rien n'est visible.
        $other = (int) (new \Entity())->add(['name' => 'Autre ' . bin2hex(random_bytes(4)), 'entities_id' => 0]);
        \Session::changeActiveEntities($other, false);
        $this->assertSame(['containers' => [], 'templates' => []], ProxmoxInventory::endOfSupport(
            LifecycleChecker::current()
        ));
        $this->assertSame(0, ProxmoxInventory::overview()['total']);
        \Session::changeActiveEntities(0, true);
        (new \Entity())->delete(['id' => $other], true);
    }

    public function testScreensEscapeImportedValues(): void
    {
        $payload = '<script>alert("ct")</script>';
        $this->data['/nodes/pve-01/lxc'][1]['name'] = $payload;
        $this->data['/nodes/pve-01/lxc/102/config']['tags'] = '<img;onerror';
        $this->data['/nodes/pve-01/lxc/102/config']['mp0'] = '/' . $payload . ',mp=/x';
        $this->data['/nodes/pve-01/storage/local/content'][] = ['volid' => 'local:vztmpl/' . $payload];
        $this->import();
        \Session::changeActiveEntities($this->entityId, false);
        $overview = ProxmoxInventory::overview();
        // Le modèle n'est pas compté comme absent de GLPI.
        $this->assertSame([4, 2], [$overview['total'], $overview['unlinked']]);

        $twig = TemplateRenderer::getInstance();
        $html = $twig->render('@dockerinventory/_proxmox_eol.html.twig', [
            'proxmox' => ProxmoxInventory::endOfSupport(LifecycleChecker::current()),
        ]);
        $html .= $twig->render('@dockerinventory/_lxc_summary.html.twig', ['lxc' => $overview]);
        ob_start();
        foreach ($this->services() as $row) {
            $service = new Service();
            $service->getFromDB((int) $row['id']);
            $service->showForm((int) $row['id']);
        }
        $this->connection()->showForm($this->connectionId);
        (new Connection())->showForm(-1, ['type' => Connection::TYPE_PROXMOX]);
        $html .= (string) ob_get_clean();
        $this->assertStringNotContainsString($payload, $html);
        $this->assertStringNotContainsString('<img;', $html);
        $this->assertStringContainsString('ct-web-01', $html);
        $this->assertStringContainsString('PVEAuditor', $html);
        $this->assertStringNotContainsString(ProxmoxFixture::SECRET, $html);
    }

    public function testUnlinkedFilterMatchesTheCounter(): void
    {
        $this->import();
        \Session::changeActiveEntities($this->entityId, false);
        $overview = ProxmoxInventory::overview();
        parse_str((string) parse_url($overview['unlinked_url'], PHP_URL_QUERY), $params);
        $data = \Search::getDatas(Service::class, $params);
        $this->assertSame($overview['unlinked'], (int) $data['data']['totalcount']);

        $kind = ['kind' => ProxmoxMapper::KIND];
        $labels = array_map(static fn (array $values): string => (string) Service::getSpecificValueToDisplay(
            'computers_id',
            $values
        ), [['computers_id' => 0] + $kind, ['computers_id' => 5] + $kind, ['computers_id' => 0, 'kind' => 'swarm']]);
        $this->assertCount(3, array_unique($labels));
        $this->assertNotSame('', (string) Service::getSpecificValueToSelect('computers_id', 'x', '0'));
    }

    public function testAutomaticAction(): void
    {
        $task = new \CronTask();
        $this->assertTrue($task->getFromDBbyName(Connection::class, Installer::CRON_PROXMOX));
        // Aucune connexion active de ce type : rien à faire, aucun appel.
        $this->connection()->update(['id' => $this->connectionId, 'is_active' => 0]);
        $active = countElementsInTable(Connection::getTable(), [
            'type' => Connection::TYPE_PROXMOX, 'is_active' => 1,
        ]);
        if ($active === 0) {
            $this->assertSame(0, Connection::cronProxmoximport($task));
        }
        $this->assertNotSame('', ProxmoxImporter::message($this->import()));
    }
}

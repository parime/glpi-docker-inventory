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
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespaceInventory;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\TestCase;

/**
 * Politiques réseau et Pod Security (#199) contre la vraie base GLPI, avec le faux Kubernetes.
 * Assertions sur des codes et des valeurs (CI en anglais, développement en français).
 */
final class NamespaceProtectionTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $fixture;

    private int $entityId = 0;

    private int $connectionId = 0;

    /** Session de connexion enregistrée par le test (GLPI 12), supprimée au tearDown. */
    private ?string $trackedSession = null;

    protected function setUp(): void
    {
        $this->fixture = KubernetesFixture::load();
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit namespaces ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->connectionId = (int) (new Connection())->add([
            'name'        => 'Cluster namespaces PHPUnit ' . $suffix,
            'type'        => Connection::TYPE_KUBERNETES,
            'entities_id' => $this->entityId,
            'url'         => 'https://kubernetes.exemple.test:6443/',
            'api_key'     => KubernetesFixture::TOKEN,
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
        $this->trackSession();
    }

    protected function tearDown(): void
    {
        global $DB;

        Hardening::uninstallSettings();
        if ($this->trackedSession !== null) {
            $DB->delete('glpi_users_sessions', ['login_session_uid' => $this->trackedSession]);
            $this->trackedSession = null;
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
        (new \Entity())->delete(['id' => $this->entityId], true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    public function testImportReadsPoliciesLevelsAndUncoveredWorkloads(): void
    {
        $report = $this->import();
        $this->assertSame(Connection::STATUS_OK, $report['status']);

        $namespaces = $this->namespaces();
        $this->assertArrayNotHasKey('kube-system', $namespaces);
        $shop = $namespaces['boutique'];
        $this->assertSame(2, $shop['netpol_count']);
        $this->assertSame('baseline', $shop['enforce']);
        $this->assertSame('restricted', $shop['warn']);
        $this->assertTrue($shop['deny_ingress']);
        $this->assertFalse($shop['deny_egress']);
        $this->assertSame([], $shop['uncovered_ingress']);
        $this->assertNotContains('deployment/vitrine', $shop['uncovered_egress']);
        $this->assertContains('statefulset/cache', $shop['uncovered_egress']);
        $this->assertSame(['cronjob/sauvegarde'], $namespaces['intranet']['uncovered_ingress']);
        $this->assertSame(0, $namespaces['bac-a-sable']['netpol_count']);

        $collector = $this->codes('k8s/daemonset/supervision/collecteur/');
        $this->assertContains(HardeningMapper::NO_NETWORK_POLICY, $collector);
        $this->assertContains(HardeningMapper::POD_SECURITY_OPEN, $collector);
        $shopCodes = $this->codes('k8s/deployment/boutique/vitrine/');
        $this->assertNotContains(HardeningMapper::NO_NETWORK_POLICY, $shopCodes);
        $this->assertNotContains(HardeningMapper::POD_SECURITY_OPEN, $shopCodes);

        $evidence = Evidence::network();
        $this->assertNotNull($evidence);
        $this->assertFalse($evidence['cni_verified']);
        $this->assertGreaterThanOrEqual(2, $evidence['counts']['without_policy']);
    }

    public function testMissingRightKeepsImportingAndShowsNotRead(): void
    {
        $report = $this->import(['networkpolicies' => 403]);

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertGreaterThan(0, $report['services']);
        $namespaces = $this->namespaces();
        $this->assertFalse($namespaces['boutique']['netpol_read']);
        $codes = $this->codes('k8s/daemonset/supervision/collecteur/');
        $this->assertNotContains(HardeningMapper::NO_NETWORK_POLICY, $codes);
        $this->assertContains(HardeningMapper::POD_SECURITY_OPEN, $codes);
        $evidence = Evidence::network();
        $this->assertNotNull($evidence);
        $this->assertGreaterThan(0, $evidence['counts']['netpol_unread']);

        // Seulement les namespaces de ce test : la base peut en contenir d'autres.
        $html = TemplateRenderer::getInstance()->render(
            '@dockerinventory/_k8s_namespaces.html.twig',
            ['namespaces' => array_values($namespaces)]
        );
        $this->assertStringContainsString('data-dockerinventory-netpol="unread"', $html);
        $this->assertStringNotContainsString('data-dockerinventory-netpol="0"', $html);
    }

    public function testRenderingAndChosenSeverity(): void
    {
        // Étiquette de namespace hostile : jamais restituée telle quelle.
        $this->fixture['namespaces'][1]['metadata']['labels'] = [
            'pod-security.kubernetes.io/enforce' => '<img src=x onerror=a()>',
        ];
        $this->import();
        $html = $this->page();
        $this->assertStringContainsString('data-dockerinventory-cni="unverified"', $html);
        // Gabarit seul : la page entière d'une instance en mode débogage contient les requêtes SQL.
        $block = TemplateRenderer::getInstance()->render(
            '@dockerinventory/_k8s_namespaces.html.twig',
            ['namespaces' => array_values($this->namespaces())]
        );
        $this->assertStringNotContainsString('<img src=x onerror', $block);
        $this->assertStringContainsString('&lt;img src=x onerror', $block);
        $this->assertStringContainsString('data-dockerinventory-namespace="boutique"', $html);
        $this->assertStringContainsString('data-dockerinventory-netpol="0"', $html);

        Hardening::saveSeverities([HardeningMapper::NO_NETWORK_POLICY => HardeningMapper::SEVERITY_CRITICAL,
            HardeningMapper::POD_SECURITY_OPEN => '<script>']);
        $this->assertSame(
            HardeningMapper::SEVERITY_CRITICAL,
            Hardening::severityOverrides()[HardeningMapper::NO_NETWORK_POLICY]
        );
        $this->assertSame(
            HardeningMapper::SEVERITY_MEDIUM,
            Hardening::severityOverrides()[HardeningMapper::POD_SECURITY_OPEN]
        );
    }

    /**
     * GLPI 12 n'accepte une session que si elle figure dans glpi_users_sessions (comme dans
     * XssTest) ; sans effet sur GLPI 11.
     */
    private function trackSession(): void
    {
        global $DB;

        $uid = $_SESSION['login_session_uid'] ?? null;
        if (
            !is_string($uid) || !$DB->tableExists('glpi_users_sessions')
            || countElementsInTable('glpi_users_sessions', ['login_session_uid' => $uid]) > 0
        ) {
            return;
        }
        $DB->insert('glpi_users_sessions', [
            'users_id'          => (int) \Session::getLoginUserID(),
            'login_session_uid' => $uid,
            'session_file'      => 'sess_' . session_id(),
            'ip_address'        => '::1',
            'user_agent'        => 'PHPUnit',
            'auth_type'         => \Auth::DB_GLPI,
            'created_at'        => \Session::getCurrentTime(),
            'last_activity_at'  => \Session::getCurrentTime(),
        ]);
        $this->trackedSession = $uid;
    }

    /**
     * @param array<string, int> $fail
     * @return array<string, mixed>
     */
    private function import(array $fail = []): array
    {
        $connection = new Connection();
        $connection->getFromDB($this->connectionId);
        $transport = KubernetesFixture::transport($this->fixture, $fail);

        return (new KubernetesImporter(static fn (Connection $c): KubernetesClient => new KubernetesClient(
            (string) $c->fields['url'],
            $c->getDecryptedApiKey(),
            '',
            $transport
        )))->import($connection);
    }

    /**
     * L'écran des gravités s'ouvre par son adresse, hors de la barre d'onglets (une ligne à 1280 px).
     */
    public function testSeveritiesScreenIsOutsideTheTabBar(): void
    {
        $this->assertSame(ConfigPage::TAB_SEVERITIES, ConfigPage::tab(ConfigPage::TAB_SEVERITIES));
        $this->assertNotContains(ConfigPage::TAB_SEVERITIES, ConfigPage::TABS);
        $urls = array_column(ConfigPage::tabs(ConfigPage::TAB_SEVERITIES), 'url');
        $this->assertNotContains(ConfigPage::url(ConfigPage::TAB_SEVERITIES), $urls);
    }

    /**
     * @return array<string, array<string, mixed>> Nom du namespace => ligne de la connexion du test.
     */
    private function namespaces(): array
    {
        $rows = [];
        foreach (NamespaceInventory::visible() as $row) {
            if ($row['connections_id'] === $this->connectionId) {
                $rows[$row['name']] = $row;
            }
        }

        return $rows;
    }

    /**
     * @return list<string> Codes des écarts du premier service dont l'identifiant commence ainsi.
     */
    private function codes(string $uid): array
    {
        global $DB;

        $row = $DB->request(['FROM' => Service::getTable(), 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->connectionId,
            'service_uid' => ['LIKE', $uid . '%'],
        ]])->current();
        $this->assertIsArray($row);

        return array_column(HardeningMapper::decode((string) $row['hardening']) ?? [], 'code');
    }

    private function page(): string
    {
        $_GET = $_REQUEST = ['view' => 'hardening'];
        $level = ob_get_level();
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/front/version.php');
        } finally {
            $output = '';
            while (ob_get_level() > $level) {
                $output = (string) ob_get_clean() . $output;
            }
            $_GET = $_REQUEST = [];
        }

        return $output;
    }
}

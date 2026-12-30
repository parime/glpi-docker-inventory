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
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Drift\EnvironmentRules;
use GlpiPlugin\Dockerinventory\Importer;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use GlpiPlugin\Dockerinventory\Version\VersionChange;
use Migration;
use PHPUnit\Framework\TestCase;

/**
 * Dérive entre la stack déclarée et ce qui tourne, et entre environnements (#87), contre la vraie base
 * GLPI, avec le jeu de données fictif du faux Portainer.
 */
final class ServiceDriftTest extends TestCase
{
    private const SETTINGS = [
        EnvironmentRules::NAME_RULES, EnvironmentRules::NAME_LABELS, ServiceDrift::COLUMN_ADDED,
    ];

    /** @var array<string, mixed> */
    private array $fixture;

    /** @var array<string, mixed> */
    private array $config = [];

    private int $connectionId = 0;

    private int $entityId = 0;

    /** Session de connexion enregistrée par le test (GLPI 12), supprimée au tearDown. */
    private ?string $trackedSession = null;

    /**
     * GLPI 12 n'accepte une session (Session::checkValidSessionId()) que si elle figure dans
     * glpi_users_sessions, ce qu'il ne fait pas pour la ligne de commande hors environnement de test :
     * la session du test y est enregistrée comme le ferait une connexion web. Sans effet sur GLPI 11.
     * Un refus reste un refus : seule l'expiration de session, sans rapport avec les droits, est évitée.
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

    private function untrackSession(): void
    {
        global $DB;

        if ($this->trackedSession !== null) {
            $DB->delete('glpi_users_sessions', ['login_session_uid' => $this->trackedSession]);
            $this->trackedSession = null;
        }
    }

    protected function setUp(): void
    {
        $this->trackSession();
        $this->config = \Config::getConfigurationValues(Settings::CONTEXT, self::SETTINGS);
        EnvironmentRules::uninstall();
        $this->fixture = PortainerFixture::load();
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit dérive ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities($this->entityId, false);
        $this->connectionId = (int) (new Connection())->add([
            'name'        => 'Portainer dérive ' . $suffix,
            'entities_id' => $this->entityId,
            'url'         => 'https://portainer.exemple.test:9443',
            'api_key'     => 'ptr_fictive_cle_derive',
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
    }

    protected function tearDown(): void
    {
        global $DB;

        \Session::changeActiveEntities(0, true);
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionId];
        foreach ($DB->request(['FROM' => InventoryStore::STACKS_TABLE, 'WHERE' => $where]) as $row) {
            (new Appliance())->delete(['id' => (int) $row['appliances_id']], true);
        }
        foreach ($DB->request(['FROM' => Service::getTable(), 'WHERE' => $where]) as $row) {
            $DB->delete(InventoryStore::PLACEMENT_TABLE, ['plugin_dockerinventory_services_id' => (int) $row['id']]);
        }
        $tables = [Service::getTable(), Node::getTable(), InventoryStore::STACKS_TABLE, VersionChange::TABLE];
        foreach ($tables as $table) {
            $DB->delete($table, $where);
        }
        (new Connection())->delete(['id' => $this->connectionId], true);
        (new \Entity())->delete(['id' => $this->entityId], true);
        EnvironmentRules::uninstall();
        \Config::setConfigurationValues(Settings::CONTEXT, $this->config);
        $_GET = $_POST = $_REQUEST = [];
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    /**
     * @return array<string, array<string, mixed>> Services de la connexion, par nom.
     */
    private function import(): array
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->connectionId));
        $report = (new Importer(fn (Connection $c): PortainerClient => new PortainerClient(
            'https://portainer.exemple.test:9443',
            'cle',
            fn (string $url): string => PortainerFixture::respond(
                $this->fixture,
                (string) parse_url($url, PHP_URL_PATH)
            )
        )))->import($connection);
        // Fichier de stack refusé (supervision) : pas une erreur d'import.
        $this->assertSame(Connection::STATUS_OK, $report['status'], (string) json_encode($report));

        return array_column((new Service())->find([
            'plugin_dockerinventory_connections_id' => $this->connectionId,
        ]), null, 'name');
    }

    /**
     * @param array<string, mixed> $service
     * @return array<string, string> Champ => statut et raison.
     */
    private static function fields(array $service): array
    {
        $fields = [];
        foreach (json_decode((string) $service['drift'], true)['items'] as $item) {
            $fields[$item['field']] = trim($item['status'] . ' ' . $item['reason']);
        }

        return $fields;
    }

    /**
     * @param array<string, mixed> $get
     */
    private function open(string $page, array $get = []): string
    {
        $_GET = $get;
        $_REQUEST = $get;
        $level = ob_get_level();
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/' . $page);
        } finally {
            $output = '';
            while (ob_get_level() > $level) {
                $output = (string) ob_get_clean() . $output;
            }
            $_GET = $_REQUEST = [];
        }

        return $output;
    }

    /**
     * @param callable(): mixed $display
     */
    private function render(callable $display): string
    {
        ob_start();
        try {
            $display();
        } finally {
            $output = (string) ob_get_clean();
        }

        return $output;
    }

    private function form(int $id): string
    {
        $service = new Service();
        $this->assertTrue($service->getFromDB($id));

        return $this->render(static fn (): bool => $service->showForm($id));
    }

    public function testImportComparesTheStackFileWithWhatRuns(): void
    {
        $services = $this->import();
        $expected = [
            'boutique_web'        => ['ok', ''],
            'boutique_api'        => ['drift', ''],
            'boutique_db'         => ['ok', ''],
            'boutique_cache'      => ['unverified', ''],
            'supervision_grafana' => ['unverified', 'file_forbidden'],
            'outil_isole'         => ['unverified', 'no_stack'],
            'adminer'             => ['ok', ''],
            'courrier'            => ['unverified', ''],
            'wiki'                => ['unverified', 'external_stack'],
            'sauvegarde-nocturne' => ['unverified', 'no_stack'],
        ];
        foreach ($expected as $name => [$status, $reason]) {
            $this->assertSame($status, $services[$name]['drift_status'], $name);
            $this->assertSame($reason, json_decode((string) $services[$name]['drift'], true)['reason'], $name);
        }
        $this->assertSame(
            ['image' => 'ok', 'tag' => 'drift', 'replicas' => 'drift'],
            self::fields($services['boutique_api'])
        );
        // Variable inconnue ; conteneur arrêté sans redémarrage automatique : jamais « conforme ».
        $this->assertSame('unverified unresolved', self::fields($services['boutique_cache'])['image']);
        $this->assertSame('unverified one_shot', self::fields($services['courrier'])['replicas']);

        $missing = [];
        foreach (
            (new \DbUtils())->getAllDataFromTable(
                InventoryStore::STACKS_TABLE,
                ['plugin_dockerinventory_connections_id' => $this->connectionId]
            ) as $row
        ) {
            $missing[$row['name']] = $row['missing_services'];
        }
        $this->assertSame('facturation', $missing['boutique']);
        // « depannage » est dans un profil : pas démarré par défaut, donc pas absent.
        $this->assertSame('', $missing['outils-recette']);
    }

    public function testNothingButImageTagAndReplicasIsStoredOrShown(): void
    {
        global $DB;

        $services = $this->import();
        $stored = json_encode($services);
        foreach ([InventoryStore::STACKS_TABLE, Connection::getTable()] as $table) {
            $stored .= json_encode(iterator_to_array($DB->request(['FROM' => $table]), false));
        }
        $stored .= $this->form((int) $services['boutique_api']['id']) . $this->open('front/service.php');
        foreach (['secret-du-fichier-compose', 'secret-de-la-stack', 'POSTGRES_PASSWORD', 'BOUTIQUE_API'] as $secret) {
            $this->assertStringNotContainsString($secret, $stored);
        }
    }

    public function testBadgeAndDetailAreShown(): void
    {
        $services = $this->import();
        $form = $this->form((int) $services['boutique_api']['id']);
        $this->assertStringContainsString('data-dockerinventory-drift="drift"', $form);
        $this->assertStringContainsString('1.8.0', $form);
        $this->assertStringContainsString('1 / 2', $form);
        $list = $this->open('front/service.php');
        $this->assertStringContainsString('facturation', $list);
        $this->assertStringContainsString('value%5D=drift', $list);

        $appliance = new Appliance();
        $this->assertTrue($appliance->getFromDB((int) $services['boutique_api']['appliances_id']));
        $this->assertStringContainsString(
            'data-dockerinventory-drift="drift"',
            $this->render(static fn () => Service::displayTabContentForItem($appliance))
        );

        $this->assertStringContainsString(
            'data-dockerinventory-drift="drift"',
            (string) Service::getSpecificValueToDisplay('drift_status', ['drift_status' => 'drift'])
        );
        $this->assertStringContainsString(
            'data-dockerinventory-drift="unverified"',
            (string) Service::getSpecificValueToDisplay('drift_status', 'inconnu')
        );
        $this->assertStringContainsString(
            'value="unverified"',
            str_replace("'", '"', (string) Service::getSpecificValueToSelect('drift_status', 'x', 'drift'))
        );
    }

    public function testRetiredAndOtherSourcesAreNeverCompliant(): void
    {
        $services = $this->import();
        $this->fixture['docker']['1']['services'] = array_values(array_filter(
            $this->fixture['docker']['1']['services'],
            static fn (array $service): bool => $service['ID'] !== 'svc-boutique-web'
        ));
        $retired = $this->import()['boutique_web'];
        $this->assertSame([1, 'unverified', null], [
            (int) $retired['is_retired'], $retired['drift_status'], $retired['drift'],
        ]);
        $this->assertNull(ServiceDrift::present($retired));
        $reasons = ServiceDrift::reasonLabels();
        $row = ['is_retired' => 0, 'drift' => null] + $services['boutique_db'];
        $row['drift_status'] = 'unverified';
        $this->assertSame($reasons['not_compared'], ServiceDrift::present($row)['reason'] ?? null);
        $row['kind'] = 'deployment';
        $this->assertSame($reasons['no_source'], ServiceDrift::present($row)['reason'] ?? null);
    }

    public function testSameApplicationInTwoEnvironments(): void
    {
        // Les trois services de la même application sur l'hôte de recette, avec leur étiquette.
        $container = $this->fixture['docker']['2']['containers'][0];
        foreach (['web' => 'boutique/web:2.5.0', 'cache' => 'redis:7.4.1'] as $name => $image) {
            $this->fixture['docker']['2']['containers'][] = [
                'Id'     => bin2hex(random_bytes(32)),
                'Names'  => ['/boutique-recette-' . $name . '-1'],
                'Image'  => $image,
                'Labels' => [
                    'com.docker.compose.project' => 'boutique-recette',
                    'com.docker.compose.service' => $name,
                    'environment'                => 'recette',
                ],
            ] + $container;
        }
        $services = $this->import();
        $web = (int) $services['web']['id'];
        $this->assertSame('recette', $services['web']['environment_label']);
        // Production inconnue : rien n'est comparé, et c'est dit.
        $all = ServiceDrift::environments();
        $this->assertSame([], $all['groups']);
        $this->assertGreaterThan(0, $all['unknown']);

        $this->post(['environment_rules' => "swarm-production = Production\nrecette = Recette"]);
        $all = ServiceDrift::environments();
        $this->assertSame(['drift' => 1, 'unverified' => 0, 'ok' => 1], $all['counts']);
        $this->assertSame(['boutique', 'web'], [$all['groups'][0]['application'], $all['groups'][0]['service']]);
        $this->assertSame(['Production', 'Recette'], array_column($all['groups'][0]['environments'], 'name'));
        $this->assertCount(1, ServiceDrift::environments($web)['groups']);

        $page = $this->open('front/version.php');
        $this->assertStringContainsString('#dockerinventory-environments', $page);
        $this->assertStringContainsString('tab=environments', $page);
        $this->assertStringContainsString('2.4.1', $this->form($web));
        $settings = $this->open('front/config.php', ['tab' => ConfigPage::TAB_ENVIRONMENTS]);
        $this->assertStringContainsString('swarm-production = Production', $settings);
        $this->assertStringContainsString('boutique-recette', $settings);

        // Autre entité : rien n'est visible.
        $other = (int) (new \Entity())->add(['name' => 'PHPUnit autre ' . $web, 'entities_id' => 0]);
        \Session::changeActiveEntities($other, false);
        try {
            $this->assertSame([], ServiceDrift::environments()['groups']);
            $this->assertSame([], ServiceDrift::overview()['missing']);
            $this->assertSame(0, array_sum(ServiceDrift::overview()['counts']));
        } finally {
            \Session::changeActiveEntities(0, true);
            (new \Entity())->delete(['id' => $other], true);
        }
    }

    /**
     * @param array<string, mixed> $post
     */
    private function post(array $post): void
    {
        $_POST = ['save_environments' => 1] + $post;
        try {
            $this->open('front/config.php');
            $this->fail('Pas de redirection.');
        } catch (\Glpi\Exception\RedirectException $e) {
            $location = (string) $e->getResponse()->headers->get('Location');
            $this->assertStringContainsString('tab=environments', $location);
        } finally {
            $_POST = [];
        }
    }

    public function testSettingsAreSavedOrRefused(): void
    {
        $this->assertSame(EnvironmentRules::DEFAULT_LABELS, EnvironmentRules::get()['labels']);
        $this->post(['environment_rules' => '*-prod = Production', 'environment_labels' => "niveau\n<x>"]);
        $saved = EnvironmentRules::get();
        $this->assertSame(['niveau'], $saved['labels']);
        $this->assertSame([['pattern' => '*-prod', 'environment' => 'Production']], $saved['rules']);
        // Règle mal écrite : tout est refusé.
        $this->post(['environment_rules' => 'production', 'environment_labels' => 'autre']);
        $this->assertSame($saved, EnvironmentRules::get());
    }

    public function testUpgradeAddsTheSameColumnsAsAFreshInstall(): void
    {
        global $DB;

        $tables = [
            Service::getTable()          => ['drift_status', 'drift', 'environment_label'],
            InventoryStore::STACKS_TABLE => ['missing_services'],
        ];
        $schema = static function () use ($DB, $tables): string {
            $columns = '';
            foreach (array_keys($tables) as $table) {
                $columns .= json_encode($DB->listFields($table, false));
            }

            return $columns;
        };
        $before = $schema();
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        foreach ($tables as $table => $fields) {
            foreach ($fields as $field) {
                $migration->dropField($table, $field);
            }
            $migration->migrationOneTable($table);
        }
        $this->assertFalse($DB->fieldExists(Service::getTable(), 'drift', false));
        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, $schema(), 'passage ' . $run);
        }
    }
}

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

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Docker\EngineClient;
use GlpiPlugin\Dockerinventory\Docker\EngineConnection;
use GlpiPlugin\Dockerinventory\Docker\EngineException;
use GlpiPlugin\Dockerinventory\Importer;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Platform\PlatformRules;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\DockerFixture;
use PHPUnit\Framework\TestCase;

/**
 * Connexion directe à un moteur Docker (#79) : réglages, secret, import et écrans.
 */
final class DockerConnectionTest extends TestCase
{
    private const URL = 'https://docker.exemple.test:2376';

    private int $entityId = 0;

    /** @var list<int> */
    private array $ids = [];

    protected function setUp(): void
    {
        $name = 'PHPUnit Docker ' . bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => $name, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
    }

    protected function tearDown(): void
    {
        global $DB;

        foreach ($this->ids as $id) {
            $where = ['plugin_dockerinventory_connections_id' => $id];
            foreach ($DB->request(['FROM' => InventoryStore::STACKS_TABLE, 'WHERE' => $where]) as $stack) {
                (new \Appliance())->delete(['id' => (int) $stack['appliances_id']], true);
            }
            foreach ($DB->request(['FROM' => Service::getTable(), 'WHERE' => $where]) as $service) {
                $DB->delete(InventoryStore::PLACEMENT_TABLE, [
                    'plugin_dockerinventory_services_id' => (int) $service['id'],
                ]);
            }
            foreach ([Service::getTable(), Node::getTable(), InventoryStore::STACKS_TABLE] as $table) {
                $DB->delete($table, $where);
            }
            (new Connection())->delete(['id' => $id], true);
        }
        (new \Entity())->delete(['id' => $this->entityId], true);
        \Session::changeActiveEntities(0, true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    /**
     * @param array<string, mixed> $input
     */
    private function add(array $input = []): int
    {
        $id = (int) (new Connection())->add($input + [
            'name'        => 'Docker PHPUnit',
            'type'        => Connection::TYPE_DOCKER,
            'entities_id' => $this->entityId,
            'url'         => self::URL,
        ]);
        if ($id > 0) {
            $this->ids[] = $id;
        }

        return $id;
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function rows(string $table, int $id, string $key): array
    {
        global $DB;

        $rows = [];
        $where = ['plugin_dockerinventory_connections_id' => $id, 'is_retired' => 0];
        foreach ($DB->request(['FROM' => $table, 'WHERE' => $where]) as $row) {
            $rows[(string) $row[$key]] = $row;
        }

        return $rows;
    }

    public function testPrivateKeyIsEncryptedAndBoundToItsServer(): void
    {
        ['certificate' => $certificate, 'key' => $key] = DockerFixture::identity();
        $id = $this->add([
            'ca_certificate'     => "Émetteur : essai\n" . $certificate,
            'client_certificate' => $certificate,
            'api_key'            => $key,
        ]);
        $saved = $this->connection($id);
        $this->assertStringNotContainsString('PRIVATE', (string) $saved->fields['api_key']);
        $this->assertSame($key, $saved->getDecryptedApiKey());
        $this->assertSame($certificate, $saved->fields['ca_certificate']);
        $this->assertInstanceOf(EngineClient::class, $saved->getEngineClient());

        // Autre serveur sans ressaisir la clé : refusé. Même serveur : clé gardée.
        $this->assertFalse($saved->update(['id' => $id, 'host' => 'autre.exemple.test', 'api_key' => '']));
        $this->assertSame(self::URL, $this->connection($id)->fields['url']);
        $this->assertTrue($this->connection($id)->update(['id' => $id, 'base_path' => '/docker', 'api_key' => '']));
        $this->assertSame($key, $this->connection($id)->getDecryptedApiKey());

        // Le certificat seul ne peut ni changer ni partir sans sa clé.
        $other = DockerFixture::identity();
        foreach (['', $other['certificate']] as $value) {
            $this->assertFalse($this->connection($id)->update(['id' => $id, 'client_certificate' => $value]));
        }
        $this->assertTrue($this->connection($id)->update([
            'id' => $id, 'client_certificate' => $other['certificate'], 'api_key' => $other['key'],
        ]));

        ob_start();
        $this->connection($id)->showForm($id);
        $html = (string) ob_get_clean();
        $this->assertStringContainsString('name="client_certificate"', $html);
        $this->assertStringNotContainsString('PRIVATE KEY', $html);
        $this->assertStringNotContainsString((string) $this->connection($id)->fields['api_key'], $html);

        $this->assertTrue($this->connection($id)->update(['id' => $id, '_clear_api_key' => 1]));
        $cleared = $this->connection($id);
        $this->assertSame(['', ''], [$cleared->getDecryptedApiKey(), (string) $cleared->fields['client_certificate']]);
        $this->assertInstanceOf(EngineClient::class, $cleared->getEngineClient());
    }

    public function testInvalidSettingsAreRefused(): void
    {
        ['certificate' => $certificate, 'key' => $key] = DockerFixture::identity();
        $pair = ['client_certificate' => $certificate, 'api_key' => $key];
        $cases = [
            'HTTP sans choix explicite'      => ['url' => 'http://docker.exemple.test:2375'],
            'clé dans le certificat'         => ['client_certificate' => $certificate . "\n" . $key] + $pair,
            'clé dans l’autorité'            => ['ca_certificate' => $key],
            'texte à la place du certificat' => ['ca_certificate' => 'pas un certificat'],
            'certificat sans clé'            => ['client_certificate' => $certificate],
            'clé sans certificat'            => ['api_key' => $key],
            'clé d’un autre certificat'      => ['api_key' => DockerFixture::identity()['key']] + $pair,
            'clé avec phrase secrète'        => ['api_key' => DockerFixture::identity('phrase')['key']] + $pair,
            'certificat client en HTTP'      => ['url' => 'http://docker.exemple.test', 'allow_http' => 1] + $pair,
        ];
        foreach ($cases as $case => $input) {
            $this->assertSame(0, $this->add($input), $case);
        }
        // Proxy en lecture joint en HTTP, choisi explicitement.
        $this->assertGreaterThan(0, $this->add(['url' => 'http://proxy.exemple.test:2375', 'allow_http' => 1]));
        // Champ propre à ce type : ignoré ailleurs.
        $wud = $this->add(['type' => Connection::TYPE_WUD, 'client_certificate' => $certificate]);
        $this->assertSame('', (string) $this->connection($wud)->fields['client_certificate']);
    }

    public function testStandaloneHostIsImported(): void
    {
        $id = $this->add(['measure_usage' => 1]);
        $connection = $this->connection($id);
        $importer = new Importer(static fn (): EngineClient => DockerFixture::client());
        $report = $importer->import($connection);
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame([], $report['errors']);
        $this->assertGreaterThan(0, $report['metrics']['measured']);
        $services = $this->rows(Service::getTable(), $id, 'service_uid');
        $this->assertCount($report['services'], $services);
        $nodes = $this->rows(Node::getTable(), $id, 'node_uid');
        $this->assertSame(['endpoint:1'], array_keys($nodes));
        $this->assertSame('docker.exemple.test', $nodes['endpoint:1']['address']);
        $this->assertSame('27.3.1', $nodes['endpoint:1']['engine_version']);
        $this->assertStringContainsString((string) $report['services'], $connection->importMessage($report));

        // Deuxième lecture : mêmes lignes ; puis plus aucun conteneur : rien n'est retiré.
        $importer->import($connection);
        $this->assertSame(array_keys($services), array_keys($this->rows(Service::getTable(), $id, 'service_uid')));
        $empty = new Importer(static fn (): EngineClient => DockerFixture::client(
            replies: ['/containers/json' => []]
        ));
        $report = $empty->import($connection);
        $this->assertSame(Importer::WARNING_ENGINE_EMPTY, $report['warnings'][0]['code']);
        $this->assertArrayHasKey(Importer::WARNING_ENGINE_EMPTY, Connection::warningLabels());
        $this->assertCount(count($services), $this->rows(Service::getTable(), $id, 'service_uid'));
    }

    public function testSwarmManagerIsImported(): void
    {
        $id = $this->add();
        $report = (new Importer(static fn (): EngineClient => DockerFixture::client(DockerFixture::SWARM)))
            ->import($this->connection($id));
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(['swarm'], array_keys($this->rows(Service::getTable(), $id, 'kind')));
        $this->assertGreaterThan(1, count($this->rows(Node::getTable(), $id, 'node_uid')));
    }

    public function testPodmanIsNotTakenForADockerEngine(): void
    {
        $id = $this->add();
        $podman = static fn (): EngineClient => DockerFixture::client(
            DockerFixture::HOST,
            ['ID' => uniqid(), 'ServerVersion' => '6.2.1'],
            replies: ['/version' => DockerFixture::PODMAN_VERSION]
        );
        $importer = new Importer($podman);
        $this->assertSame(Connection::STATUS_OK, $importer->import($this->connection($id))['status']);
        $importer->import($this->connection($id));
        $nodes = $this->rows(Node::getTable(), $id, 'node_uid');
        $this->assertSame(['endpoint:1'], array_keys($nodes));
        $version = (string) $nodes['endpoint:1']['engine_version'];
        $this->assertSame('Podman 6.2.1', $version);
        $this->assertSame(
            [['component' => PlatformRules::COMPONENT_RUNTIME, 'runtime' => 'podman', 'version' => '6.2.1']],
            PlatformInventory::nodeComponents((string) $nodes['endpoint:1']['role'], $version)
        );
        $this->assertStringContainsString('Podman 6.2.1', EngineConnection::test($podman())['message']);
    }

    public function testRefusedPathKeepsTheInventory(): void
    {
        $id = $this->add();
        $connection = $this->connection($id);
        (new Importer(static fn (): EngineClient => DockerFixture::client()))->import($connection);
        $before = $this->rows(Service::getTable(), $id, 'service_uid');
        $report = (new Importer(static fn (): EngineClient => DockerFixture::client(refused: ['/images/json'])))
            ->import($connection);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(EngineException::FORBIDDEN, $report['errors'][0]['code']);
        $this->assertSame(array_keys($before), array_keys($this->rows(Service::getTable(), $id, 'service_uid')));
    }

    public function testConnectionTestReadsWhatTheImportNeeds(): void
    {
        $calls = [];
        $result = EngineConnection::test(DockerFixture::client(DockerFixture::HOST, [], $calls));
        $this->assertTrue($result['ok']);
        $this->assertFalse($result['warning'] ?? true);
        $this->assertStringContainsString('27.3.1', $result['message']);
        $this->assertSame(['/version', '/info', '/containers/json', '/images/json'], $calls);

        $this->assertTrue(EngineConnection::test(DockerFixture::client(DockerFixture::SWARM))['ok']);
        $worker = DockerFixture::client(DockerFixture::HOST, ['Swarm' => ['LocalNodeState' => 'active']]);
        $this->assertTrue(EngineConnection::test($worker)['warning'] ?? false);

        // Chemin refusé par le proxy : nommé dans le message.
        $refused = EngineConnection::test(DockerFixture::client(refused: ['/images/json']));
        $this->assertFalse($refused['ok']);
        $this->assertStringContainsString('/images/json', $refused['message']);
        $this->assertStringContainsString(EngineException::labels()[EngineException::FORBIDDEN], $refused['message']);
    }

    public function testAutomaticActionAndNewForm(): void
    {
        $task = new \CronTask();
        $this->assertTrue($task->getFromDBbyName(Connection::class, Installer::CRON_DOCKER));
        if (countElementsInTable(Connection::getTable(), ['type' => Connection::TYPE_DOCKER, 'is_active' => 1]) === 0) {
            $this->assertSame(0, Connection::cronDockerimport($task));
        }
        ob_start();
        (new Connection())->showForm(-1, ['type' => Connection::TYPE_DOCKER]);
        $html = (string) ob_get_clean();
        foreach (['ca_certificate', 'client_certificate', 'api_key', 'measure_usage', 'ticket_enabled'] as $field) {
            $this->assertMatchesRegularExpression('/name=[\'"]' . $field . '[\'"]/', $html);
        }
        $this->assertStringNotContainsString('_clear_api_key', $html);
    }
}

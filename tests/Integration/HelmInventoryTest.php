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
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Helm\ChartRepository;
use GlpiPlugin\Dockerinventory\Helm\HelmException;
use GlpiPlugin\Dockerinventory\Helm\HelmInventory;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\HelmFixture;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\TestCase;

/**
 * Releases Helm (#88) contre la vraie base GLPI : import idempotent, comparaison, lecture partielle,
 * entités, réglage. Assertions sur des codes et des valeurs, jamais sur des libellés.
 */
final class HelmInventoryTest extends TestCase
{
    private const REPOSITORY = 'https://charts.exemple.test/stable';

    /** @var array<string, mixed> */
    private array $fixture;

    private int $entityId = 0;

    private int $connectionId = 0;

    /** @var list<string> Adresses demandées aux dépôts de charts. */
    private array $asked = [];

    /** Index servi, ou null : dépôt injoignable. */
    private ?string $index = null;

    protected function setUp(): void
    {
        $this->fixture = KubernetesFixture::load();
        $this->label('deployments', 0, HelmFixture::metadata('site', 'vitrine-1.2.0', '5.1'));
        $this->label('statefulsets', 0, HelmFixture::metadata('site', 'cache-3.0.0'));
        $this->label('services', 1, HelmFixture::metadata('portail', 'portail-0.4.0'));
        $this->index = HelmFixture::index(['cache' => ['3.0.0'], 'vitrine' => ['2.0.0', '1.2.0']]);
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit Helm ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->connectionId = (int) (new Connection())->add([
            'name'              => 'Cluster Helm PHPUnit ' . $suffix,
            'type'              => Connection::TYPE_KUBERNETES,
            'entities_id'       => $this->entityId,
            'url'               => 'https://kubernetes.exemple.test:6443/',
            'api_key'           => KubernetesFixture::TOKEN,
        ]);
        $this->assertGreaterThan(0, $this->connectionId);
    }

    protected function tearDown(): void
    {
        global $DB;

        $where = ['plugin_dockerinventory_connections_id' => $this->connectionId];
        foreach ($DB->request(['FROM' => InventoryStore::STACKS_TABLE, 'WHERE' => $where]) as $stack) {
            (new Appliance())->delete(['id' => (int) $stack['appliances_id']], true);
        }
        foreach ([Service::getTable(), Node::getTable(), InventoryStore::STACKS_TABLE] as $table) {
            $DB->delete($table, $where);
        }
        (new Connection())->delete(['id' => $this->connectionId], true);
        (new \Entity())->delete(['id' => $this->entityId], true);
        \Session::changeActiveEntities(0, true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    public function testNothingIsAskedWithoutRepository(): void
    {
        $report = $this->import();

        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(3, $report['helm_releases']);
        $this->assertSame([], $this->asked);
        $rows = $this->rows();
        $this->assertSame(['cache', 'portail', 'vitrine'], array_keys($rows));
        $this->assertSame('5.1', $rows['vitrine']['app_version']);
        $this->assertSame('', $rows['vitrine']['check_status']);

        // Import suivant identique : mêmes lignes.
        $this->import();
        $this->assertCount(3, $this->rows());
    }

    public function testComparisonOncePerDay(): void
    {
        global $DB;

        $this->configure(self::REPOSITORY . '/index.yaml');
        $this->import();
        $this->assertSame([self::REPOSITORY . '/index.yaml'], $this->asked);
        $rows = $this->rows();
        $this->assertSame(['2.0.0', HelmInventory::CHECK_DONE, self::REPOSITORY], [
            $rows['vitrine']['latest_version'], $rows['vitrine']['check_status'], $rows['vitrine']['repository'],
        ]);
        $this->assertSame('3.0.0', $rows['cache']['latest_version']);
        $this->assertSame(HelmInventory::CHECK_NOT_PUBLISHED, $rows['portail']['check_status']);

        $this->import();
        $this->assertCount(1, $this->asked);
        $this->assertSame('2.0.0', $this->rows()['vitrine']['latest_version']);

        // Release mise à jour : comparée aussitôt. Un jour plus tard : relue.
        $this->label('deployments', 0, HelmFixture::metadata('site', 'vitrine-2.0.0'));
        $this->import();
        $this->assertCount(2, $this->asked);
        $DB->update(HelmInventory::TABLE, ['date_check' => '2020-01-01 00:00:00'], $this->where());
        $this->import();
        $this->assertCount(3, $this->asked);

        // Réglage vidé : comparaisons oubliées, plus aucun appel.
        $this->configure('');
        $this->assertSame('', $this->rows()['vitrine']['latest_version']);
        $this->import();
        $this->assertCount(3, $this->asked);
    }

    public function testUnreachableRepositoryIsAWarningAndRetried(): void
    {
        $this->configure(self::REPOSITORY);
        $this->index = null;
        $report = $this->import();

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame(
            [['endpoint' => 'charts.exemple.test', 'code' => HelmException::UNREACHABLE]],
            $report['warnings']
        );
        $this->assertSame(HelmInventory::CHECK_UNREAD, $this->rows()['vitrine']['check_status']);
        $this->assertGreaterThan(0, $report['services']);

        $this->index = HelmFixture::index(['vitrine' => ['1.2.0']]);
        $this->assertSame(Connection::STATUS_OK, $this->import()['status']);
        $this->assertSame('1.2.0', $this->rows()['vitrine']['latest_version']);
    }

    public function testPartialReadingKeepsReleasesAndFullReadingRemovesThem(): void
    {
        $this->import();
        $this->import(['services' => 403]);
        $this->assertArrayHasKey('portail', $this->rows());

        $this->fixture['services'][1]['metadata']['labels'] = [];
        $this->import();
        $this->assertArrayNotHasKey('portail', $this->rows());
    }

    public function testVisibleFollowsEntitiesAndEscapesLabels(): void
    {
        $this->label('daemonsets', 0, HelmFixture::metadata('<img src=x onerror=a()>', ''));
        $this->configure(self::REPOSITORY);
        $this->import();

        $visible = $this->visible();
        $this->assertCount(4, $visible);
        $this->assertSame('vitrine', $visible[0]['chart']);
        $this->assertSame('danger', $visible[0]['gap']['color']);
        $html = TemplateRenderer::getInstance()->render(
            '@dockerinventory/_helm_releases.html.twig',
            ['helm' => ['has_cluster' => true, 'outdated' => 1, 'rows' => $visible]]
        );
        $this->assertStringContainsString('data-dockerinventory-release="portail"', $html);
        $this->assertStringNotContainsString('<img src=x', $html);

        $other = (int) (new \Entity())->add(['name' => 'PHPUnit Helm autre ' . $this->entityId, 'entities_id' => 0]);
        \Session::changeActiveEntities($other, false);
        $this->assertSame([], $this->visible());
        \Session::changeActiveEntities(0, true);
        (new \Entity())->delete(['id' => $other], true);
    }

    public function testUncheckedReasonsDiffer(): void
    {
        $helps = array_map(static fn (array $case): string => HelmInventory::uncheckedInfo(...$case)['help'], [
            ['', ''], ['', '1.0.0'], [HelmInventory::CHECK_UNREAD, '1.0.0'],
            [HelmInventory::CHECK_NOT_PUBLISHED, '1.0.0'],
        ]);
        $this->assertCount(4, array_unique($helps));
    }

    public function testRepositoriesSettingIsChecked(): void
    {
        $connection = $this->connection();
        $many = implode("\n", array_map(static fn (int $i): string => "https://c$i.exemple.test", range(0, 10)));
        foreach (['http://charts.exemple.test', 'oci://charts.exemple.test/x', $many] as $refused) {
            $connection->update(['id' => $this->connectionId, 'helm_repositories' => $refused]);
            $this->assertSame('', (string) $this->connection()->fields['helm_repositories']);
        }
        $this->configure(" https://a.exemple.test/ \r\nhttps://b.exemple.test/index.yaml");
        $this->assertSame(
            "https://a.exemple.test\nhttps://b.exemple.test",
            $this->connection()->fields['helm_repositories']
        );
    }

    public function testPurgedConnectionRemovesItsReleases(): void
    {
        $this->import();
        (new Connection())->delete(['id' => $this->connectionId], true);
        $this->assertSame(0, countElementsInTable(HelmInventory::TABLE, $this->where()));
    }

    /**
     * @param array<string, mixed> $metadata
     */
    private function label(string $resource, int $i, array $metadata): void
    {
        $this->fixture[$resource][$i]['metadata'] = $metadata + $this->fixture[$resource][$i]['metadata'];
    }

    private function configure(string $repositories): void
    {
        $this->assertTrue(
            $this->connection()->update(['id' => $this->connectionId, 'helm_repositories' => $repositories])
        );
    }

    private function connection(): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->connectionId));

        return $connection;
    }

    /**
     * @param array<string, int> $fail
     * @return array<string, mixed>
     */
    private function import(array $fail = []): array
    {
        $client = new KubernetesClient(
            'https://kubernetes.exemple.test:6443',
            KubernetesFixture::TOKEN,
            '',
            KubernetesFixture::transport($this->fixture, $fail)
        );
        $repository = new ChartRepository(function (string $url): string {
            $this->asked[] = $url;

            return $this->index ?? throw new \RuntimeException('Connection refused');
        });

        return (new KubernetesImporter(static fn (): KubernetesClient => $client, $repository))
            ->import($this->connection());
    }

    /**
     * @return array<string, int>
     */
    private function where(): array
    {
        return ['plugin_dockerinventory_connections_id' => $this->connectionId];
    }

    /**
     * @return array<string, array<string, mixed>> Chart => ligne.
     */
    private function rows(): array
    {
        global $DB;

        $rows = [];
        $criteria = ['FROM' => HelmInventory::TABLE, 'WHERE' => $this->where(), 'ORDER' => 'chart'];
        foreach ($DB->request($criteria) as $row) {
            $rows[(string) $row['chart']] = $row;
        }

        return $rows;
    }

    /**
     * Releases visibles de cette connexion (la base peut en contenir d'autres).
     *
     * @return list<array<string, mixed>>
     */
    private function visible(): array
    {
        return array_values(array_filter(
            HelmInventory::visible()['rows'],
            fn (array $row): bool => $row['connections_id'] === $this->connectionId
        ));
    }
}

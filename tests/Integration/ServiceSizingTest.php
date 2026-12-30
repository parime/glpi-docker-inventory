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
use GlpiPlugin\Dockerinventory\Importer;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceSizing;
use GlpiPlugin\Dockerinventory\Sizing\SizingRules;
use GlpiPlugin\Dockerinventory\Sizing\SizingSettings;
use GlpiPlugin\Dockerinventory\Sizing\UsageReader;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use PHPUnit\Framework\TestCase;

/**
 * Dimensionnement (#93) contre la vraie base GLPI, avec les faux Kubernetes et Portainer en mémoire.
 * Assertions sur des codes et des valeurs, jamais sur des libellés.
 */
final class ServiceSizingTest extends TestCase
{
    private const START = '2026-12-01 08:00:00';
    private const METRICS = KubernetesClient::METRICS_RESOURCES['podmetrics'];
    private const METRICS_V1 = KubernetesClient::METRICS_RESOURCES['podmetrics_v1'];

    /** @var array<string, mixed> */
    private array $kubernetes;

    /** @var array<string, mixed> */
    private array $portainer;

    private int $entityId = 0;

    /** @var array<string, int> Type => connexion. */
    private array $connections = [];

    /** @var list<string> Chemins demandés. */
    private array $asked = [];

    private string $savedTime = '';

    protected function setUp(): void
    {
        $this->savedTime = (string) $_SESSION['glpi_currenttime'];
        $_SESSION['glpi_currenttime'] = self::START;
        SizingSettings::uninstall();
        $this->kubernetes = KubernetesFixture::load();
        $this->portainer = PortainerFixture::load();
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit mesures ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        foreach ([Connection::TYPE_KUBERNETES, Connection::TYPE_PORTAINER] as $type) {
            $this->connections[$type] = (int) (new Connection())->add([
                'name'        => $type . ' PHPUnit ' . $suffix,
                'type'        => $type,
                'entities_id' => $this->entityId,
                'url'         => 'https://' . $type . '.exemple.test/',
                'api_key'     => KubernetesFixture::TOKEN,
            ]);
            $this->assertGreaterThan(0, $this->connections[$type]);
        }
    }

    protected function tearDown(): void
    {
        global $DB;

        foreach ($this->connections as $id) {
            $where = ['plugin_dockerinventory_connections_id' => $id];
            foreach ($DB->request(['FROM' => InventoryStore::STACKS_TABLE, 'WHERE' => $where]) as $stack) {
                (new Appliance())->delete(['id' => (int) $stack['appliances_id']], true);
            }
            foreach ([Service::getTable(), Node::getTable(), InventoryStore::STACKS_TABLE] as $table) {
                $DB->delete($table, $where);
            }
            (new Connection())->delete(['id' => $id], true);
        }
        (new \Entity())->delete(['id' => $this->entityId], true);
        SizingSettings::uninstall();
        $_SESSION['glpi_currenttime'] = $this->savedTime;
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        \Session::changeActiveEntities(0, true);
    }

    public function testNothingIsMeasuredByDefault(): void
    {
        $this->assertSame(UsageReader::DISABLED, $this->importKubernetes()['metrics']);
        $this->assertSame(UsageReader::DISABLED, $this->importPortainer()['metrics']);

        $this->assertSame([], array_filter(
            $this->asked,
            static fn (string $path): bool => str_contains($path, 'metrics.k8s.io') || str_ends_with($path, '/stats')
        ));
        $this->assertSame(0, $this->usages(Connection::TYPE_KUBERNETES));
        $this->assertSame('', ServiceSizing::metricsMessage(['metrics' => UsageReader::DISABLED]));
        // Réservations et limites sont lues avec l'inventaire, sans appel de plus.
        $rows = $this->services(Connection::TYPE_KUBERNETES);
        $this->assertSame(SizingRules::NO_MEASURE, $rows['boutique/vitrine/api']['sizing_status']);
        $this->assertSame(SizingRules::LIMITS_FULL, $rows['boutique/vitrine/api']['limits_status']);
        $this->assertSame(SizingRules::NO_REFERENCE, $rows['intranet/portail/journal']['sizing_status']);
        $this->assertSame(SizingRules::LIMITS_NONE, $rows['intranet/portail/journal']['limits_status']);
        $this->assertSame(SizingRules::LIMITS_PARTIAL, $rows['supervision/collecteur/collecteur']['limits_status']);
    }

    public function testKubernetesVerdictsNeedEnoughMeasures(): void
    {
        $this->measure(Connection::TYPE_KUBERNETES);
        $report = $this->importKubernetes();
        $this->assertSame(
            ['measured' => 4, 'enabled' => true, 'skipped' => 0, 'error' => ''],
            $report['metrics']
        );
        $this->assertSame(1, count(array_keys($this->asked, self::METRICS, true)));
        $rows = $this->services(Connection::TYPE_KUBERNETES);
        $this->assertSame(SizingRules::INSUFFICIENT, $rows['boutique/vitrine/api']['sizing_status']);
        // Pod en attente : aucune mesure.
        $this->assertSame(SizingRules::NO_MEASURE, $rows['boutique/cache/redis']['sizing_status']);

        // Nouvelle lecture deux minutes plus tard : aucune mesure de plus.
        $this->advance(120);
        $this->assertSame(0, $this->importKubernetes()['metrics']['measured']);

        // Dix mesures en neuf jours, seuils ramenés à dix mesures et sept jours.
        $this->assertTrue(SizingSettings::save(['threshold' => 50, 'min_samples' => 10, 'min_days' => 7]));
        for ($day = 1; $day <= 9; $day++) {
            $this->advance(DAY_TIMESTAMP);
            $this->importKubernetes();
        }
        $rows = $this->services(Connection::TYPE_KUBERNETES);
        $expected = [
            'boutique/vitrine/api'              => SizingRules::OVERSIZED,
            'intranet/portail/wiki'             => SizingRules::FIT,
            'intranet/portail/journal'          => SizingRules::NO_REFERENCE,
            'supervision/collecteur/collecteur' => SizingRules::ABOVE,
        ];
        foreach ($expected as $key => $status) {
            $this->assertSame($status, $rows[$key]['sizing_status'], $key);
        }

        // Fiche : instance la plus chargée des deux pods, période et nombre de mesures.
        $detail = ServiceSizing::present($rows['boutique/vitrine/api']);
        $this->assertNotNull($detail);
        $this->assertSame([10, self::START, true], [
            $detail['samples'], $detail['first_at'], $detail['is_measured'],
        ]);
        $this->assertSame([7, 21], array_column($detail['lines'], 'percent'));
        $html = TemplateRenderer::getInstance()->render(
            '@dockerinventory/_sizing_detail.html.twig',
            ['sizing' => $detail]
        );
        $this->assertStringContainsString('ti-arrows-minimize', $html);
        $this->assertNull(ServiceSizing::present(['is_retired' => 1] + $rows['boutique/vitrine/api']));

        // Un seuil plus bas change le verdict sans nouvelle mesure ; un réglage hors bornes est refusé.
        $this->assertTrue(SizingSettings::save(['threshold' => 5, 'min_samples' => 10, 'min_days' => 7]));
        $this->assertFalse(SizingSettings::save(['threshold' => 5, 'min_samples' => 1, 'min_days' => 7]));
        ServiceSizing::refresh();
        $this->assertSame(
            SizingRules::FIT,
            $this->services(Connection::TYPE_KUBERNETES)['boutique/vitrine/api']['sizing_status']
        );
    }

    public function testMissingMetricsApiLeavesTheImportUntouched(): void
    {
        $this->measure(Connection::TYPE_KUBERNETES);
        $cases = [
            [UsageReader::METRICS_FORBIDDEN, ['podmetrics' => 403]],
            [UsageReader::METRICS_UNAVAILABLE, ['podmetrics' => 503]],
        ];
        foreach ($cases as [$code, $fail]) {
            $report = $this->importKubernetes($fail);
            $this->assertSame([Connection::STATUS_OK, $code], [$report['status'], $report['metrics']['error']]);
            $this->assertStringContainsString(
                ServiceSizing::errorLabels()[$code],
                ServiceSizing::metricsMessage($report)
            );
        }
        $items = $this->kubernetes['podmetrics'];
        unset($this->kubernetes['podmetrics']);
        $report = $this->importKubernetes();
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame([], $report['warnings']);
        $this->assertSame(UsageReader::METRICS_ABSENT, $report['metrics']['error']);
        $this->assertSame(0, $this->usages(Connection::TYPE_KUBERNETES));
        $this->assertGreaterThan(0, $report['services']);

        // Cluster qui ne sert plus que la version v1.
        $this->kubernetes['podmetrics_v1'] = $items;
        $this->assertSame(4, $this->importKubernetes()['metrics']['measured']);
        $this->assertContains(self::METRICS_V1, $this->asked);
    }

    public function testDockerMeasuresProcessorBetweenTwoReadings(): void
    {
        $this->measure(Connection::TYPE_PORTAINER);
        $first = $this->importPortainer();
        $this->assertSame(['', 0], [$first['metrics']['error'], $first['metrics']['skipped']]);
        $this->assertSame(5, $first['metrics']['measured']);
        $usage = $this->summary('sauvegarde-nocturne');
        // Première lecture : la mémoire seulement, le compteur de processeur n'a pas de point de départ.
        $this->assertSame([1, 0, null, 40 * 1048576], [
            $usage['samples'], $usage['cpu_samples'], $usage['cpu_max'], $usage['mem_max'],
        ]);

        $this->advance(HOUR_TIMESTAMP);
        $this->importPortainer();
        $usage = $this->summary('sauvegarde-nocturne');
        $this->assertSame([2, 1], [$usage['samples'], $usage['cpu_samples']]);
        $this->assertEqualsWithDelta(20000, $usage['cpu_max'], 5);

        // Service Swarm : réservations lues, consommation jamais mesurée.
        $swarm = array_filter(
            $this->services(Connection::TYPE_PORTAINER),
            static fn (array $row): bool => $row['service_uid'] === 'svc-boutique-api'
        );
        $this->assertSame([SizingRules::NO_MEASURE], array_column($swarm, 'sizing_status'));
    }

    public function testDockerFailureStopsReadingsOnly(): void
    {
        $this->measure(Connection::TYPE_PORTAINER);
        $report = $this->importPortainer(true);

        $this->assertSame($this->importPortainer()['status'], $report['status']);
        $this->assertNotSame('', $report['metrics']['error']);
        $this->assertSame([0, 5], [$report['metrics']['measured'], $report['metrics']['skipped']]);
    }

    public function testOldDaysAreForgottenAndDisablingErasesTheHistory(): void
    {
        $this->measure(Connection::TYPE_KUBERNETES);
        $this->importKubernetes();
        $this->advance(DAY_TIMESTAMP);
        $this->importKubernetes();
        $this->assertSame(8, $this->usages(Connection::TYPE_KUBERNETES));
        $this->advance((UsageStore::HISTORY_DAYS + 1) * DAY_TIMESTAMP);
        $this->importKubernetes();
        $this->assertSame(4, $this->usages(Connection::TYPE_KUBERNETES));

        // Service supprimé : son historique aussi.
        $id = (int) $this->services(Connection::TYPE_KUBERNETES)['boutique/vitrine/api']['id'];
        (new Service())->delete(['id' => $id], true);
        $this->assertSame(3, $this->usages(Connection::TYPE_KUBERNETES));

        $this->measure(Connection::TYPE_KUBERNETES, 0);
        $this->assertSame(0, $this->usages(Connection::TYPE_KUBERNETES));
    }

    public function testOverviewOnlyWhenAConnectionMeasures(): void
    {
        \Session::changeActiveEntities($this->entityId, false);
        $this->importKubernetes();
        $before = ServiceSizing::overview();
        $this->assertSame(null, $before);

        $this->measure(Connection::TYPE_KUBERNETES);
        $this->importKubernetes();
        $overview = ServiceSizing::overview();
        $this->assertNotNull($overview);
        $counts = array_column($overview['rows'], 'count', 'url');
        $total = countElementsInTable(
            Service::getTable(),
            ['plugin_dockerinventory_connections_id' => $this->connections[Connection::TYPE_KUBERNETES]]
        );
        $this->assertSame($total, array_sum($counts));
        $this->assertGreaterThan(0, $overview['unlimited']);
        $html = TemplateRenderer::getInstance()->render(
            '@dockerinventory/_sizing_summary.html.twig',
            ['sizing' => $overview, 'settings_url' => '']
        );
        $this->assertStringContainsString('ti-hourglass', $html);
    }

    public function testFormats(): void
    {
        $this->assertStringContainsString('<', ServiceSizing::formatCpu(500));
        $this->assertStringNotContainsString('<', ServiceSizing::formatCpu(250000));
        $this->assertStringContainsString('512', ServiceSizing::formatMemory(512 * 1048576));
        $this->assertStringContainsString('2', ServiceSizing::formatMemory(2048 * 1048576));
        $column = Service::getSpecificValueToDisplay('sizing_status', ['sizing_status' => SizingRules::ABOVE]);
        $this->assertStringContainsString('ti-arrow-bar-to-up', $column);
        $this->assertNotSame('', Service::getSpecificValueToDisplay('limits_status', SizingRules::LIMITS_NONE));
        $this->assertStringContainsString(
            'value=\'' . SizingRules::OVERSIZED . '\'',
            str_replace('"', '\'', Service::getSpecificValueToSelect('sizing_status', 'champ', ''))
        );
    }

    private function advance(int $seconds): void
    {
        $_SESSION['glpi_currenttime'] = date(
            'Y-m-d H:i:s',
            (int) strtotime((string) $_SESSION['glpi_currenttime']) + $seconds
        );
    }

    private function measure(string $type, int $value = 1): void
    {
        $this->assertTrue(
            (new Connection())->update(['id' => $this->connections[$type], 'measure_usage' => $value])
        );
    }

    private function connection(string $type): Connection
    {
        $connection = new Connection();
        $connection->getFromDB($this->connections[$type]);

        return $connection;
    }

    /**
     * @param array<string, int> $fail
     * @return array<string, mixed>
     */
    private function importKubernetes(array $fail = []): array
    {
        $transport = KubernetesFixture::transport($this->kubernetes, $fail, $this->asked);

        return (new KubernetesImporter(static fn (Connection $c): KubernetesClient => new KubernetesClient(
            (string) $c->fields['url'],
            $c->getDecryptedApiKey(),
            '',
            $transport
        )))->import($this->connection(Connection::TYPE_KUBERNETES));
    }

    /**
     * @return array<string, mixed>
     */
    private function importPortainer(bool $statsFail = false): array
    {
        return (new Importer(fn (Connection $c): PortainerClient => new PortainerClient(
            (string) $c->fields['url'],
            $c->getDecryptedApiKey(),
            function (string $url) use ($statsFail): string {
                $path = (string) parse_url($url, PHP_URL_PATH);
                $this->asked[] = $path;
                if ($statsFail && str_ends_with($path, '/stats')) {
                    throw new \RuntimeException('HTTP 500 returned for "' . $url . '".');
                }

                return PortainerFixture::respond($this->portainer, $path);
            }
        )))->import($this->connection(Connection::TYPE_PORTAINER));
    }

    private function usages(string $type): int
    {
        return countElementsInTable(
            UsageStore::TABLE,
            ['plugin_dockerinventory_connections_id' => $this->connections[$type]]
        );
    }

    /**
     * @return array<string, array<string, mixed>> « namespace/charge/conteneur » (Kubernetes) ou nom => ligne.
     */
    private function services(string $type): array
    {
        global $DB;

        $rows = [];
        $criteria = ['FROM' => Service::getTable(), 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->connections[$type],
        ]];
        foreach ($DB->request($criteria) as $row) {
            $key = $type === Connection::TYPE_KUBERNETES
                ? implode('/', array_slice(explode('/', (string) $row['service_uid']), 2))
                : $row['name'];
            $rows[(string) $key] = $row;
        }

        return $rows;
    }

    /**
     * @return array<string, mixed>
     */
    private function summary(string $service): array
    {
        $id = (int) $this->services(Connection::TYPE_PORTAINER)[$service]['id'];

        return UsageStore::summaries(
            ['plugin_dockerinventory_services_id' => $id],
            (string) $_SESSION['glpi_currenttime']
        )[$id];
    }
}

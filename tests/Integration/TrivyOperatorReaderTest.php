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
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Kubernetes\TrivyOperatorReader;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\TestCase;

/**
 * Rapports de Trivy Operator (#89) sur le faux cluster : analyses enregistrées dans l'entité de la
 * connexion et retirées quand l'image n'a plus de rapport, cluster sans Trivy Operator, listes
 * refusées, rapport déposé qui reprend la main, cloisonnement par entité, rien d'autre que des GET
 * sur les rapports, jamais le contenu d'un secret.
 */
final class TrivyOperatorReaderTest extends TestCase
{
    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    private int $connectionA = 0;

    private int $connectionB = 0;

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->entityA = (int) (new \Entity())->add(['name' => 'PHPUnit Trivy A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) (new \Entity())->add(['name' => 'PHPUnit Trivy B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        foreach (['A' => $this->entityA, 'B' => $this->entityB] as $letter => $entity) {
            $id = (int) (new Connection())->add([
                'name'        => 'Cluster Trivy ' . $letter . ' ' . $this->suffix,
                'type'        => Connection::TYPE_KUBERNETES,
                'entities_id' => $entity,
                'url'         => 'https://kubernetes-' . strtolower($letter) . '.exemple.test:6443/',
                'api_key'     => KubernetesFixture::TOKEN,
            ]);
            $this->assertGreaterThan(0, $id);
            if ($letter === 'A') {
                $this->connectionA = $id;
            } else {
                $this->connectionB = $id;
            }
        }
    }

    protected function tearDown(): void
    {
        global $DB;

        foreach ([$this->entityA, $this->entityB] as $entity) {
            $DB->delete(ImageScan::getTable(), ['entities_id' => $entity]);
        }
        foreach ([$this->connectionA, $this->connectionB] as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        foreach ([$this->entityA, $this->entityB] as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
        \Session::changeActiveEntities(0, true);
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    /**
     * @param array<string, int> $fail
     * @param array<string, mixed>|null $fixture
     * @param list<string>|null $log
     */
    private function reader(array $fail = [], ?array $fixture = null, ?array &$log = null): TrivyOperatorReader
    {
        $fixture ??= KubernetesFixture::load();
        $transport = KubernetesFixture::transport($fixture, $fail, $log);

        return new TrivyOperatorReader(static fn (Connection $c): KubernetesClient => new KubernetesClient(
            (string) $c->fields['url'],
            KubernetesFixture::TOKEN,
            '',
            $transport
        ));
    }

    /**
     * @return array<string, array<string, mixed>> Analyses de l'entité, par nom.
     */
    private function scans(int $entity): array
    {
        global $DB;

        $rows = [];
        foreach ($DB->request(['FROM' => ImageScan::getTable(), 'WHERE' => ['entities_id' => $entity]]) as $row) {
            $rows[(string) $row['name']] = $row;
        }

        return $rows;
    }

    public function testReportsBecomeScansOfTheConnectionEntity(): void
    {
        $log = [];
        $report = $this->reader([], null, $log)->read($this->connection($this->connectionA));

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame([], $report['errors']);
        $this->assertSame(2, $report['counts']['images']);
        $this->assertSame(1, $report['counts']['skipped']);
        $this->assertSame(1, $report['audits']['configauditreports']['critical']);
        $this->assertSame(1, $report['audits']['exposedsecretreports']['high']);
        $this->assertSame(1, $report['audits']['rbacassessmentreports']['critical']);
        // Quatre listes de rapports, une requête chacune ; rien d'autre n'est lu (ni secrets, ni pods).
        $this->assertSame(array_values(KubernetesClient::TRIVY_RESOURCES), $log);

        $scans = $this->scans($this->entityA);
        $this->assertEqualsCanonicalizing(
            ['redis:7.4.1', 'registre.exemple.test/boutique/vitrine:2.4.1'],
            array_keys($scans)
        );
        $vitrine = $scans['registre.exemple.test/boutique/vitrine:2.4.1'];
        $this->assertSame(ScanReportParser::SCANNER_TRIVY_OPERATOR, $vitrine['scanner']);
        $this->assertSame($this->connectionA, (int) $vitrine['plugin_dockerinventory_connections_id']);
        $this->assertSame(1, (int) $vitrine['critical']);
        $this->assertSame([], $this->scans($this->entityB));

        // Compte rendu gardé sur la connexion, sans le contenu du secret trouvé.
        $connection = $this->connection($this->connectionA);
        $this->assertSame(Connection::STATUS_WARNING, (int) $connection->fields['last_trivy_status']);
        $this->assertNotEmpty($connection->fields['last_trivy_date']);
        $this->assertStringNotContainsString('VALEUR-FICTIVE', (string) $connection->fields['last_trivy_report']);
        $this->assertStringNotContainsString('VALEUR-FICTIVE', (string) json_encode($this->scans($this->entityA)));
    }

    public function testScanWithoutReportIsRemovedOnlyAfterACompleteList(): void
    {
        $fixture = KubernetesFixture::load();
        $this->reader([], $fixture)->read($this->connection($this->connectionA));
        $this->assertCount(2, $this->scans($this->entityA));

        // Liste refusée : rien n'est retiré, erreur dite.
        $report = $this->reader(['vulnerabilityreports' => 403], $fixture)->read($this->connection($this->connectionA));
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(
            [['endpoint' => 'vulnerabilityreports', 'code' => KubernetesException::FORBIDDEN]],
            $report['errors']
        );
        $this->assertSame(['vulnerabilityreports'], TrivyOperatorReader::forbidden($report));
        $this->assertCount(2, $this->scans($this->entityA));

        // L'image redis n'a plus de rapport : son analyse est retirée, l'autre reste.
        $fixture['vulnerabilityreports'] = array_slice($fixture['vulnerabilityreports'], 0, 2);
        $report = $this->reader([], $fixture)->read($this->connection($this->connectionA));
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(1, $report['counts']['removed']);
        $this->assertSame(['registre.exemple.test/boutique/vitrine:2.4.1'], array_keys($this->scans($this->entityA)));
    }

    public function testClusterWithoutTrivyOperator(): void
    {
        $fixture = KubernetesFixture::load();
        foreach (array_keys(KubernetesClient::TRIVY_RESOURCES) as $resource) {
            unset($fixture[$resource]);
        }
        $report = $this->reader([], $fixture)->read($this->connection($this->connectionA));

        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(TrivyOperatorReader::ERROR_NOT_INSTALLED, $report['errors'][0]['code']);
        $this->assertArrayHasKey(TrivyOperatorReader::ERROR_NOT_INSTALLED, Connection::errorLabels());
        $this->assertStringContainsString(
            Connection::errorLabels()[TrivyOperatorReader::ERROR_NOT_INSTALLED],
            Connection::trivyMessage($report)
        );
        $this->assertSame([], $this->scans($this->entityA));
    }

    public function testOtherReportsRefusedOrMissingAreWarnings(): void
    {
        $fixture = KubernetesFixture::load();
        unset($fixture['rbacassessmentreports']);
        $report = $this->reader(['exposedsecretreports' => 403], $fixture)->read($this->connection($this->connectionA));

        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $codes = array_column($report['warnings'], 'code', 'endpoint');
        $this->assertSame(KubernetesImporter::WARNING_FORBIDDEN, $codes['exposedsecretreports']);
        $this->assertSame(TrivyOperatorReader::ERROR_NOT_INSTALLED, $codes['rbacassessmentreports']);
        $this->assertArrayHasKey(TrivyOperatorReader::ERROR_NOT_INSTALLED, Connection::warningLabels());
        $this->assertArrayHasKey(TrivyOperatorReader::WARNING_SKIPPED, Connection::warningLabels());
        $this->assertCount(2, $this->scans($this->entityA));
    }

    public function testUploadedScansAreNeverRemovedByTheClusterRead(): void
    {
        global $DB;

        $this->reader()->read($this->connection($this->connectionA));
        // Rapport déposé à la main pour une autre image : jamais retiré par la lecture du cluster.
        $DB->insert(ImageScan::getTable(), [
            'name' => 'nginx:1.27', 'entities_id' => $this->entityA, 'image' => 'nginx',
            'image_key' => 'docker.io/library/nginx', 'tag' => '1.27', 'scanner' => ScanReportParser::SCANNER_TRIVY,
        ]);
        $fixture = KubernetesFixture::load();
        $fixture['vulnerabilityreports'] = [];
        $report = $this->reader([], $fixture)->read($this->connection($this->connectionA));

        $this->assertSame(2, $report['counts']['removed']);
        $this->assertSame(['nginx:1.27'], array_keys($this->scans($this->entityA)));
    }

    public function testManualReadNeedsAKubernetesConnection(): void
    {
        // Avec le vrai client : cluster injoignable (exemple.test), échec dit, rien n'est enregistré.
        $result = ManualRead::trivy($this->connectionA);
        $this->assertSame(ERROR, $result[1]);
        $this->assertSame([], $this->scans($this->entityA));

        $portainer = (int) (new Connection())->add([
            'name'        => 'Portainer Trivy ' . $this->suffix,
            'type'        => Connection::TYPE_PORTAINER,
            'entities_id' => $this->entityA,
            'url'         => 'https://portainer.exemple.test/',
            'api_key'     => 'cle-fictive',
        ]);
        $result = ManualRead::trivy($portainer);
        (new Connection())->delete(['id' => $portainer], true);
        $this->assertSame(ERROR, $result[1]);
        $this->assertNull(ManualRead::run(['inconnu' => 1], []));
    }

    public function testAutomaticReadSettingIsKeptOnlyForKubernetes(): void
    {
        $connection = new Connection();
        $this->assertTrue($connection->update(['id' => $this->connectionA, 'k8s_trivy_operator' => 'oui']));
        $this->assertSame(1, (int) $this->connection($this->connectionA)->fields['k8s_trivy_operator']);
        $this->assertTrue($connection->update(['id' => $this->connectionA, 'k8s_trivy_operator' => 0]));
        $this->assertSame(0, (int) $this->connection($this->connectionA)->fields['k8s_trivy_operator']);
        // Champs tenus par la lecture, jamais par le formulaire.
        $this->assertTrue($connection->update(['id' => $this->connectionA, 'last_trivy_status' => 1]));
        $this->assertSame(0, (int) $this->connection($this->connectionA)->fields['last_trivy_status']);
    }

    public function testClustersOfTheActiveEntitiesOnly(): void
    {
        $this->reader()->read($this->connection($this->connectionA));
        \Session::changeActiveEntities($this->entityB, false);
        $names = array_column(ImageScan::trivyClusters(), 'name');
        \Session::changeActiveEntities(0, true);

        $this->assertContains('Cluster Trivy B ' . $this->suffix, $names);
        $this->assertNotContains('Cluster Trivy A ' . $this->suffix, $names);
        $clusters = array_column(ImageScan::trivyClusters(), null, 'id');
        $this->assertSame(Connection::STATUS_WARNING, $clusters[$this->connectionA]['status']);
        $this->assertNotSame('', $clusters[$this->connectionA]['message']);
        $this->assertSame(1, $clusters[$this->connectionA]['audits']['configauditreports']['critical']);
    }
}

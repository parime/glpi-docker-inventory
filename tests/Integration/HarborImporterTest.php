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
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Harbor\ArtifactFindings;
use GlpiPlugin\Dockerinventory\Harbor\ArtifactSboms;
use GlpiPlugin\Dockerinventory\Harbor\HarborClient;
use GlpiPlugin\Dockerinventory\Harbor\HarborImporter;
use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\Harbor\ImageSignature;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageProvenance;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\Importer;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\HarborFixture;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use GlpiPlugin\Dockerinventory\Ticket\VulnTickets;
use ITILFollowup;
use PHPUnit\Framework\TestCase;
use Ticket;

/**
 * Lecture de Harbor contre la vraie base GLPI : services du faux Portainer, artefacts et analyses
 * du faux Harbor (tests/mock-harbor/fixture.json) servis en mémoire, tickets de vulnérabilité.
 */
final class HarborImporterTest extends TestCase
{
    use LinkedTicketAssertions;

    private const HOST = 'registry.exemple.test:5000';

    private int $entityId = 0;

    private int $portainerId = 0;

    private int $harborId = 0;

    /** @var array<string, int> */
    private array $services = [];

    /** @var array<string, mixed> */
    private array $fixture = [];

    protected function setUp(): void
    {
        global $DB;

        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit Harbor ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->portainerId = (int) (new Connection())->add([
            'name'        => 'Portainer Harbor PHPUnit ' . $suffix,
            'entities_id' => $this->entityId,
            'url'         => 'https://portainer.exemple.test:9443',
            'api_key'     => 'ptr_fictive_cle_harbor',
        ]);
        $this->harborId = (int) (new Connection())->add([
            'name'          => 'Harbor PHPUnit ' . $suffix,
            'type'          => Connection::TYPE_HARBOR,
            'entities_id'   => $this->entityId,
            'url'           => 'https://harbor.exemple.test',
            'registry_host' => self::HOST,
            'username'      => 'robot$lecture',
            'api_key'       => 'robot_mot_de_passe_fictif',
        ]);
        $this->assertGreaterThan(0, $this->harborId);
        $fixture = PortainerFixture::load();
        $connection = new Connection();
        $connection->getFromDB($this->portainerId);
        (new Importer(static fn (Connection $c): PortainerClient => new PortainerClient(
            'https://portainer.exemple.test:9443',
            'ptr_fictive_cle_harbor',
            static fn (string $url): string
                => PortainerFixture::respond($fixture, (string) parse_url($url, PHP_URL_PATH))
        )))->import($connection);
        foreach (
            $DB->request(['SELECT' => ['id', 'name'], 'FROM' => Service::getTable(),
            'WHERE' => ['plugin_dockerinventory_connections_id' => $this->portainerId]]) as $row
        ) {
            $this->services[(string) $row['name']] = (int) $row['id'];
        }
        $this->fixture = HarborFixture::load();
        HarborArtifact::resetCache();
    }

    protected function tearDown(): void
    {
        global $DB;

        $ids = array_values($this->services);
        if ($ids !== []) {
            $DB->delete(VulnTickets::TABLE, ['plugin_dockerinventory_services_id' => $ids]);
            $DB->delete('glpi_plugin_dockerinventory_services_nodes', ['plugin_dockerinventory_services_id' => $ids]);
        }
        foreach ((new Ticket())->find(['entities_id' => $this->entityId]) as $row) {
            (new Ticket())->delete(['id' => (int) $row['id']], true);
        }
        foreach (
            $DB->request(['SELECT' => ['appliances_id'], 'FROM' => 'glpi_plugin_dockerinventory_stacks',
            'WHERE' => ['plugin_dockerinventory_connections_id' => $this->portainerId]]) as $row
        ) {
            (new Appliance())->delete(['id' => (int) $row['appliances_id']], true);
        }
        foreach (
            [Service::getTable(), 'glpi_plugin_dockerinventory_nodes', 'glpi_plugin_dockerinventory_stacks'] as $table
        ) {
            $DB->delete($table, ['plugin_dockerinventory_connections_id' => $this->portainerId]);
        }
        $DB->delete(HarborArtifact::getTable(), ['plugin_dockerinventory_connections_id' => $this->harborId]);
        $DB->delete(HarborImporter::PROJECTS_TABLE, ['plugin_dockerinventory_connections_id' => $this->harborId]);
        (new Connection())->delete(['id' => $this->portainerId], true);
        (new Connection())->delete(['id' => $this->harborId], true);
        (new \Entity())->delete(['id' => $this->entityId], true);
        HarborArtifact::resetCache();
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    /**
     * @param array<string, string> $fail
     * @param list<string>|null $log
     * @return array<string, mixed>
     */
    private function import(array $fail = [], ?array &$log = null, bool $tickets = false): array
    {
        $harbor = new Connection();
        $harbor->getFromDB($this->harborId);
        // Transport créé ici : la fonction fléchée ne garderait pas la référence au journal.
        $transport = HarborFixture::transport($this->fixture, $fail, $log);
        $report = (new HarborImporter(
            static fn (Connection $c): HarborClient => new HarborClient(
                'https://harbor.exemple.test',
                'robot$lecture',
                'robot_mot_de_passe_fictif',
                $transport
            ),
            $tickets
        ))->import($harbor);
        HarborArtifact::resetCache();

        return $report;
    }

    /**
     * @return array<string, mixed>
     */
    private function artifact(string $repository, string $digestStart): array
    {
        global $DB;

        $row = $DB->request(['FROM' => HarborArtifact::getTable(), 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->harborId,
            'repository'                            => $repository,
            'digest'                                => ['LIKE', 'sha256:' . $digestStart . '%'],
        ]])->current();
        $this->assertIsArray($row, $repository . ' ' . $digestStart);

        return $row;
    }

    private function countArtifacts(bool $retired): int
    {
        return countElementsInTable(HarborArtifact::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->harborId,
            'is_retired'                            => $retired ? 1 : 0,
        ]);
    }

    public function testImportProjectsArtifactsAndScans(): void
    {
        $log = [];
        $report = $this->import([], $log);

        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(3, $report['projects']);
        $this->assertSame(7, $report['repositories']);
        $this->assertSame(9 + 130, $report['artifacts']);
        $this->assertSame(6, $report['scanned']);
        $this->assertSame(139, $this->countArtifacts(false));
        // Pagination : 130 artefacts générés => deux pages de 100.
        $this->assertSame(2, count(array_filter($log, static fn (string $p): bool => str_contains($p, 'ci-cache'))));
        $this->assertContains('/api/v2.0/projects/archives/repositories/anciens%252Fportail/artifacts', $log);

        $wiki = $this->artifact('outils/wiki', 'dddd');
        $this->assertSame('outils', $wiki['project']);
        $this->assertSame('3.2.0, 3.2', $wiki['tags']);
        $this->assertSame('success', $wiki['scan_status']);
        $this->assertSame('critical', $wiki['severity']);
        $this->assertSame([1, 3, 5, 9, 6], [(int) $wiki['critical'], (int) $wiki['high'], (int) $wiki['medium'],
            (int) $wiki['low'], (int) $wiki['fixable']]);
        $this->assertSame(187654321, (int) $wiki['size']);
        $this->assertStringStartsWith('Trivy', $wiki['scanner']);
        $this->assertSame('not_scanned', $this->artifact('outils/courrier-test', 'c120')['scan_status']);
        $this->assertSame('running', $this->artifact('boutique/api', 'a1a0')['scan_status']);
        // Analyse restée « en cours » dans Harbor : affichée comme telle, pas « non analysée ».
        $running = HarborArtifact::present($this->artifact('boutique/api', 'a1a0'));
        $this->assertSame(HarborArtifact::statusLabels()['running'], $running['severity']['label']);
        $this->assertSame('', $this->artifact('boutique/api', 'a1a0')['severity']);
        $this->assertSame('error', $this->artifact('archives/anciens/portail', '0a0a')['scan_status']);

        $connection = new Connection();
        $connection->getFromDB($this->harborId);
        $this->assertSame(Connection::STATUS_OK, (int) $connection->fields['last_scan_status']);
        $saved = (string) $connection->fields['last_scan_report'];
        $this->assertStringNotContainsString('robot_mot_de_passe_fictif', $saved);

        // Idempotence : aucune ligne en plus, rien de retiré.
        $again = $this->import();
        $this->assertSame(0, $again['retired']);
        $this->assertSame(139, $this->countArtifacts(false));
        $this->assertSame(0, $this->countArtifacts(true));
        $this->assertSame(3, countElementsInTable(HarborImporter::PROJECTS_TABLE, [
            'plugin_dockerinventory_connections_id' => $this->harborId,
        ]));
    }

    public function testServicesAreLinkedByDigestThenTag(): void
    {
        $this->import();
        $service = new Service();

        $service->getFromDB($this->services['wiki']);
        $wiki = HarborArtifact::forService($service);
        $this->assertSame(HarborLinker::METHOD_DIGEST, $wiki['method']);
        $this->assertSame('critical', $wiki['artifact']['severity_code']);
        $this->assertSame('managed', $wiki['provenance_code']);

        // Empreinte déployée sans tag dans Harbor (le tag 3.2.0 a été reconstruit).
        $service->getFromDB($this->services['indexeur']);
        $indexer = HarborArtifact::forService($service);
        $this->assertSame(HarborLinker::METHOD_DIGEST, $indexer['method']);
        $this->assertSame('high', $indexer['artifact']['severity_code']);

        // Service Swarm non épinglé : par le tag.
        $service->getFromDB($this->services['boutique_api']);
        $this->assertSame(HarborLinker::METHOD_TAG, HarborArtifact::forService($service)['method']);

        // Vrai Harbor 2.14 et Docker 29 : l'hôte garde l'empreinte de l'index multi-plateforme,
        // absente de Harbor. Rattaché par le tag, gravité du tag affichée (pas « non analysée »).
        global $DB;
        $DB->update(Service::getTable(), ['digest' => 'sha256:' . str_repeat('9', 64)], [
            'id' => $this->services['wiki'],
        ]);
        HarborArtifact::resetCache();
        $service->getFromDB($this->services['wiki']);
        $index = HarborArtifact::forService($service);
        $this->assertSame(HarborLinker::METHOD_TAG_DIGEST_DIFFERS, $index['method']);
        $this->assertSame('critical', $index['artifact']['severity_code']);
        $overview = HarborArtifact::overview('', '', '', true);
        $rows = array_values(array_filter(
            $overview['deployed'],
            fn (array $row): bool => $row['id'] === $this->services['wiki']
        ));
        $this->assertSame('critical', $rows[0]['severity_code'] ?? null);

        // Image de Docker Hub : hors registre maîtrisé, sans artefact.
        $service->getFromDB($this->services['boutique_db']);
        $postgres = HarborArtifact::forService($service);
        $this->assertNull($postgres['artifact']);
        $this->assertSame('unmanaged', $postgres['provenance_code']);

        // Liste saisie : Docker Hub déclaré maîtrisé.
        $text = HarborSettings::text();
        try {
            HarborSettings::save("docker.io\n" . self::HOST);
            HarborArtifact::resetCache();
            $this->assertSame('managed', HarborArtifact::forService($service)['provenance_code']);
        } finally {
            HarborSettings::save($text);
            HarborArtifact::resetCache();
        }
    }

    /**
     * Signature et tag des images déployées (#76), dans la fiche, la page et la preuve pour GRC Manager.
     */
    public function testImageProvenance(): void
    {
        global $DB;

        $service = new Service();
        $of = function (string $name) use ($service): array {
            $service->getFromDB($this->services[$name]);

            return HarborArtifact::forService($service);
        };
        // Avant toute lecture de Harbor : non vérifiée, jamais « sans signature ».
        $this->assertSame(ImageSignature::UNVERIFIED, $of('wiki')['signature_code']);

        $this->import();
        $wiki = $of('wiki');
        $this->assertSame(ImageSignature::COSIGN, $wiki['signature_code']);
        $this->assertSame([], $wiki['findings']);
        $this->assertNull($wiki['moving_tag']);
        $this->assertSame([ImageProvenance::UNSIGNED], $of('indexeur')['findings']);
        // Rattachée par le tag, image hors de Harbor : la signature n'est pas prouvée.
        $this->assertSame(ImageSignature::UNVERIFIED, $of('boutique_api')['signature_code']);
        $this->assertSame(
            [ImageProvenance::UNMANAGED, ImageProvenance::SIGNATURE_UNVERIFIED],
            $of('boutique_db')['findings']
        );
        $DB->update(Service::getTable(), ['tag' => 'latest'], ['id' => $this->services['boutique_db']]);
        $this->assertContains(ImageProvenance::MOVING_TAG, $of('boutique_db')['findings']);

        // Une signature ajoutée ou retirée dans Harbor est relue.
        unset($this->fixture['projects'][0]['repositories']['wiki'][0]['accessories']);
        $this->import();
        $this->assertSame(ImageSignature::NONE, $of('wiki')['signature_code']);

        \Session::changeActiveEntities($this->entityId, false);
        try {
            $unsigned = HarborArtifact::overview('', ImageProvenance::UNSIGNED, '', false);
            $names = array_column($unsigned['deployed'], 'name');
            $this->assertContains('wiki', $names);
            $this->assertNotContains('boutique_db', $names);
            $this->assertCount($unsigned['findings'][ImageProvenance::UNSIGNED], $names);

            $evidence = Evidence::imageProvenance(1000);
            $this->assertIsArray($evidence);
            $this->assertSame($evidence['images'], array_sum($evidence['signature_counts']));
            $this->assertSame($evidence['images'], array_sum($evidence['provenance_counts']));
            $this->assertSame(count($names), $evidence['signature_counts']['unsigned']);
            $rows = array_column($evidence['services'], null, 'service');
            $this->assertCount($evidence['moving_tags'], array_filter(
                $rows,
                static fn (array $row): bool => in_array(ImageProvenance::MOVING_TAG, $row['findings'], true)
            ));
            $this->assertSame([ImageProvenance::UNSIGNED], $rows['wiki']['findings']);
            $this->assertSame($this->entityId, $rows['wiki']['entities_id']);
            $this->assertSame(
                [ImageProvenance::UNMANAGED, ImageProvenance::MOVING_TAG],
                $rows['boutique_db']['findings'],
                'une signature non lue n’est pas un constat'
            );
            $this->assertArrayNotHasKey('boutique_api', $rows);
        } finally {
            \Session::changeActiveEntities(0, true);
        }
    }

    public function testRetiredArtifactsComeBack(): void
    {
        $this->import();
        $original = $this->fixture;
        // Artefact 3.1.0 supprimé de Harbor, projet « archives » supprimé.
        array_pop($this->fixture['projects'][0]['repositories']['wiki']);
        array_pop($this->fixture['projects']);

        $report = $this->import();

        $this->assertSame(2, $report['retired']);
        $this->assertSame(1, (int) $this->artifact('outils/wiki', 'd310')['is_retired']);
        $this->assertSame(1, (int) $this->artifact('archives/anciens/portail', '0a0a')['is_retired']);
        $this->assertSame(1, countElementsInTable(HarborImporter::PROJECTS_TABLE, [
            'plugin_dockerinventory_connections_id' => $this->harborId,
            'name'                                  => 'archives',
            'is_retired'                            => 1,
        ]));

        $this->fixture = $original;
        $this->import();
        $this->assertSame(0, (int) $this->artifact('outils/wiki', 'd310')['is_retired']);
        $this->assertSame(0, $this->countArtifacts(true));
    }

    public function testErrorsDoNotRetireAndRateLimitStops(): void
    {
        $this->import();
        array_pop($this->fixture['projects'][0]['repositories']['wiki']);

        // Erreur sur le dépôt wiki : lecture partielle, l'artefact absent n'est pas retiré.
        $partial = $this->import(['/api/v2.0/projects/outils/repositories/wiki/' => 'HTTP 500 returned']);
        $this->assertSame(Connection::STATUS_PARTIAL, $partial['status']);
        $this->assertSame(
            [['endpoint' => 'outils/wiki', 'code' => RegistryException::SERVER_ERROR]],
            $partial['errors']
        );
        $this->assertSame(0, (int) $this->artifact('outils/wiki', 'd310')['is_retired']);
        $this->assertGreaterThan(100, $partial['artifacts'], 'les autres dépôts sont lus');

        // Limite de requêtes dès les dépôts du premier projet : plus aucun appel, rien de retiré.
        $log = [];
        $limited = $this->import(['/api/v2.0/projects/outils/repositories' => 'HTTP 429 returned'], $log);
        $this->assertSame(Connection::STATUS_PARTIAL, $limited['status']);
        $this->assertCount(2, $log, 'projets, puis dépôts du premier projet seulement');
        $this->assertSame(0, $limited['retired']);
        $this->assertSame(0, $this->countArtifacts(true));

        // Liste des projets illisible : échec, rien de modifié.
        $failed = $this->import(['/api/v2.0/projects' => 'HTTP 401 returned']);
        $this->assertSame(Connection::STATUS_ERROR, $failed['status']);
        $this->assertSame(139, $this->countArtifacts(false));
    }

    /**
     * #92 : le compteur des images corrigibles et le filtre suivent la même règle.
     */
    public function testFixableFilterMatchesItsCounter(): void
    {
        $this->import();
        \Session::changeActiveEntities($this->entityId, true);
        $all = HarborArtifact::overview('', '', '', false);
        $filtered = HarborArtifact::overview('', '', '', false, true);

        $this->assertGreaterThan(0, $all['fixable']);
        $this->assertLessThan(count($all['deployed']), $all['fixable']);
        $this->assertCount($all['fixable'], $filtered['deployed']);
        $this->assertSame($all['fixable'], $filtered['fixable'], 'le compteur ne dépend pas du filtre');
        $this->assertSame($all['deployed_counts'], $filtered['deployed_counts']);
        foreach ($filtered['deployed'] as $row) {
            $this->assertTrue($row['artifact']['scanned']);
            $this->assertGreaterThan(0, $row['artifact']['fixable']);
        }
        // Critique et corrigible à la fois : les filtres se combinent.
        foreach (HarborArtifact::overview('critical', '', '', true, true)['artifacts'] as $artifact) {
            $this->assertSame('critical', $artifact['severity_code']);
            $this->assertTrue(HarborArtifact::isFixable($artifact));
        }
        $this->assertFalse(HarborArtifact::isFixable(HarborArtifact::present(
            $this->artifact('outils/courrier-test', 'c120')
        )));
        \Session::changeActiveEntities(0, true);
    }

    /**
     * #92 : détail lu seulement si la connexion le demande, une fois par analyse, pour les images
     * déployées ; une erreur n'abîme pas la lecture de Harbor.
     */
    public function testVulnerabilityDetailsAreOptionalAndBounded(): void
    {
        $isDetail = static fn (string $path): bool => str_ends_with($path, '/additions/vulnerabilities');
        $stored = fn (): int => countElementsInTable(
            ArtifactFindings::TABLE,
            ['plugin_dockerinventory_connections_id' => $this->harborId]
        );
        $log = [];
        $report = $this->import([], $log);
        $this->assertFalse($report['details']['enabled']);
        $this->assertCount(0, array_filter($log, $isDetail), 'aucun appel de plus par défaut');
        $this->assertStringNotContainsString(
            Connection::harborDetailsMessage(['enabled' => true]),
            Connection::harborMessage($report)
        );
        $wiki = $this->artifact('outils/wiki', 'dddd');
        $this->assertSame('disabled', ArtifactFindings::present($wiki)['state']);

        $harbor = new Connection();
        $harbor->getFromDB($this->harborId);
        $this->assertTrue($harbor->update(['id' => $this->harborId, 'harbor_details' => 1]));
        $this->assertSame('pending', ArtifactFindings::present($wiki)['state']);

        // Droit manquant : signalé à part, la lecture reste réussie, un seul essai.
        $log = [];
        $path = '/api/v2.0/projects/outils/repositories/wiki/artifacts/';
        $api = '/api/v2.0/projects/boutique/repositories/api/artifacts/';
        $refused = $this->import([$path => 'HTTP 403 returned', $api => 'HTTP 403 returned'], $log);
        $this->assertSame(Connection::STATUS_OK, $refused['status']);
        $this->assertSame(RegistryException::FORBIDDEN, $refused['details']['error']);
        $this->assertGreaterThan(0, $refused['details']['pending']);
        $this->assertStringContainsString(
            Connection::errorLabels()[RegistryException::FORBIDDEN],
            Connection::harborMessage($refused)
        );

        $log = [];
        $read = $this->import([], $log);
        $this->assertSame(Connection::STATUS_OK, $read['status']);
        $this->assertSame('', $read['details']['error']);
        $this->assertSame(0, $read['details']['pending']);
        $details = array_filter($log, $isDetail);
        $this->assertNotEmpty($details);
        foreach ($details as $called) {
            $this->assertStringNotContainsString('ci-cache', $called, 'images déployées seulement');
        }
        $wiki = $this->artifact('outils/wiki', 'dddd');
        $view = ArtifactFindings::present($wiki);
        $this->assertSame('read', $view['state']);
        $this->assertTrue($view['has_v4']);
        $this->assertCount((int) $wiki['total'], $view['findings']);
        $this->assertSame('3.0.15-1', $view['findings'][0]['fixed']);
        $this->assertSame('4.0', $view['findings'][0]['cvss']['version']);
        // Rapport absent (404) : retenu, pas redemandé à chaque passage.
        $this->assertSame('error', ArtifactFindings::present($this->artifact('boutique/api', 'a190'))['state']);

        \Session::changeActiveEntities($this->entityId, true);
        $this->assertSame([(int) $wiki['id'] => 9.3], ArtifactFindings::cvss4());
        $detail = HarborArtifact::visibleDetail((int) $wiki['id'], true);
        $this->assertNotNull($detail);
        $this->assertCount((int) $wiki['fixable'], $detail['details']['findings']);
        $this->assertNull(HarborArtifact::visibleDetail(0, false));
        // Artefact d'une entité hors des entités actives : jamais montré.
        $other = (int) (new \Entity())->add(['name' => 'PHPUnit autre ' . bin2hex(random_bytes(4)),
            'entities_id' => 0]);
        \Session::changeActiveEntities($other, false);
        $this->assertNull(HarborArtifact::visibleDetail((int) $wiki['id'], false));
        $this->assertSame([], ArtifactFindings::cvss4());
        \Session::changeActiveEntities(0, true);
        (new \Entity())->delete(['id' => $other], true);

        // Analyse inchangée : aucun appel ; nouvelle analyse : relue.
        $log = [];
        $this->import([], $log);
        $this->assertCount(0, array_filter($log, $isDetail));
        $this->fixture['projects'][0]['repositories']['wiki'][0]['scan']['end_time'] = '2026-11-15T03:00:00.000Z';
        $log = [];
        $this->assertSame(1, $this->import([], $log)['details']['read']);
        $this->assertCount(1, array_filter($log, $isDetail));

        // Option retirée : détail effacé.
        $this->assertGreaterThan(0, $stored());
        $harbor->getFromDB($this->harborId);
        $this->assertTrue($harbor->update(['id' => $this->harborId, 'harbor_details' => 0]));
        $this->assertSame(0, $stored());
    }

    /**
     * #77 : SBOM produits par Harbor, lus seulement si la connexion le demande, une fois par SBOM, pour
     * les images déployées ; un SBOM déposé par une personne n'est jamais remplacé.
     */
    public function testSbomsAreOptionalAndReadOnce(): void
    {
        global $DB;

        $isSbom = static fn (string $path): bool => str_ends_with($path, '/additions/sbom');
        $where = ['plugin_dockerinventory_connections_id' => $this->harborId];
        $log = [];
        $report = $this->import([], $log);
        $this->assertFalse($report['sboms']['enabled']);
        $this->assertCount(0, array_filter($log, $isSbom), 'aucun appel de plus par défaut');
        $this->assertSame('', Connection::harborSbomMessage($report['sboms']));

        $harbor = new Connection();
        $harbor->getFromDB($this->harborId);
        $this->assertTrue($harbor->update(['id' => $this->harborId, 'harbor_sbom' => 1]));

        // Droit manquant : signalé à part, la lecture reste réussie.
        $sbom = $this->fixture['projects'][0]['repositories']['wiki'][0]['sbom'];
        $path = '/api/v2.0/projects/outils/repositories/wiki/artifacts/' . rawurlencode($sbom['digest']);
        $refused = $this->import([$path => 'HTTP 403 returned']);
        $this->assertSame(Connection::STATUS_OK, $refused['status']);
        $this->assertSame(RegistryException::FORBIDDEN, $refused['sboms']['error']);
        $this->assertSame(1, $refused['sboms']['pending']);
        $this->assertStringContainsString(
            Connection::errorLabels()[RegistryException::FORBIDDEN],
            Connection::harborMessage($refused)
        );

        $log = [];
        $read = $this->import([], $log);
        $this->assertSame([1, 0, ''], [$read['sboms']['read'], $read['sboms']['pending'], $read['sboms']['error']]);
        $this->assertGreaterThan(0, $read['sboms']['without']);
        $this->assertSame([$path . '/additions/sbom'], array_values(array_filter($log, $isSbom)));
        \Session::changeActiveEntities($this->entityId, true);
        $service = new Service();
        $this->assertTrue($service->getFromDB($this->services['wiki']));
        $card = ImageSbom::forService($service);
        $this->assertNotNull($card);
        $this->assertSame([3, 1, 1, true], [
            $card['total'], $card['unknown'], $card['levels']['applies'], $card['from_harbor'],
        ]);

        // Inchangé : aucun appel. SBOM illisible : essayé une fois, l'ancien reste.
        $log = [];
        $this->import([], $log);
        $this->assertCount(0, array_filter($log, $isSbom));
        $this->fixture['projects'][0]['repositories']['wiki'][0]['sbom'] = [
            'digest' => 'sha256:' . str_repeat('6', 64), 'document' => ['spdxVersion' => 'SPDX-3.0'],
        ];
        $this->assertCount(1, $this->import([])['sboms']['failed']);
        $log = [];
        $this->assertCount(1, $this->import([], $log)['sboms']['failed']);
        $this->assertCount(0, array_filter($log, $isSbom));
        $this->assertSame(1, countElementsInTable(ImageSbom::getTable(), $where));
        // Trop gros d'après Harbor : pas téléchargé.
        $this->fixture['projects'][0]['repositories']['wiki'][0]['sbom'] = [
            'digest' => 'sha256:' . str_repeat('7', 64), 'size' => 999999999, 'document' => [],
        ];
        $log = [];
        $this->assertCount(1, $this->import([], $log)['sboms']['failed']);
        $this->assertCount(0, array_filter($log, $isSbom));

        // Déposé par une personne : gardé, plus relu dans Harbor.
        $this->fixture['projects'][0]['repositories']['wiki'][0]['sbom'] = $sbom;
        $DB->update(ImageSbom::getTable(), ['plugin_dockerinventory_connections_id' => 0, 'total' => 42], $where);
        $log = [];
        $this->import([], $log);
        $this->assertCount(0, array_filter($log, $isSbom));
        $card = ImageSbom::forService($service);
        $this->assertSame([42, false], [$card['total'] ?? 0, $card['from_harbor'] ?? null]);
        $DB->update(ImageSbom::getTable(), $where, ['entities_id' => $this->entityId]);

        // Image qui ne tourne plus : retiré ; option désactivée : tout est retiré.
        $DB->update(Service::getTable(), ['is_retired' => 1], ['id' => $this->services['wiki']]);
        $this->import([]);
        $this->assertSame(0, countElementsInTable(ImageSbom::getTable(), $where));
        $DB->update(Service::getTable(), ['is_retired' => 0], ['id' => $this->services['wiki']]);
        $this->import([]);
        $this->assertSame(1, countElementsInTable(ImageSbom::getTable(), $where));
        $harbor->getFromDB($this->harborId);
        $this->assertTrue($harbor->update(['id' => $this->harborId, 'harbor_sbom' => 0]));
        $this->assertSame(0, countElementsInTable(ImageSbom::getTable(), $where));
        ArtifactSboms::forget(0);
        \Session::changeActiveEntities(0, true);
    }

    public function testVulnerabilityTicketsWithoutDuplicates(): void
    {
        $portainer = new Connection();
        $portainer->getFromDB($this->portainerId);
        $this->assertTrue($portainer->update([
            'id'                   => $this->portainerId,
            'ticket_vuln_enabled'  => 1,
            'ticket_vuln_severity' => 'critique ou rien', // valeur invalide => « critique »
        ]));
        $portainer->getFromDB($this->portainerId);
        $this->assertSame('critical', $portainer->fields['ticket_vuln_severity']);

        $report = $this->import([], $log, true);

        // Critiques : wiki (empreinte) et boutique_api (tag) ; indexeur n'a que des hautes.
        $this->assertSame(2, $report['tickets']['created']);
        $wikiTicket = VulnTickets::ticketFor($this->services['wiki']);
        $this->assertNotNull($wikiTicket);
        // Titre traduit selon la langue de l'instance : l'image y figure toujours.
        $this->assertStringContainsString('outils/wiki:3.2.0', $wikiTicket['name']);
        $this->assertSame(1, countElementsInTable(VulnTickets::TABLE, [
            'plugin_dockerinventory_services_id' => $this->services['wiki'],
            'tickets_id'                         => $wikiTicket['id'],
            'critical'                           => 1,
            'high'                               => 3,
        ]));
        $this->assertNotNull(VulnTickets::ticketFor($this->services['boutique_api']));
        $this->assertNull(VulnTickets::ticketFor($this->services['indexeur']));

        $this->assertLinkedTicketFollowsTheTicketRight($this->services['wiki'], $wikiTicket['id']);

        // Deuxième lecture : aucun doublon, aucun suivi.
        $again = $this->import([], $log, true);
        $this->assertSame(0, $again['tickets']['created']);
        $this->assertSame(0, $again['tickets']['followups']);

        // Le ticket est pris en charge par quelqu'un : la nouvelle analyse donne un suivi, sans
        // changer son statut.
        $ticket = new Ticket();
        $ticket->update(['id' => $wikiTicket['id'], 'status' => \CommonITILObject::ASSIGNED]);
        $this->fixture['projects'][0]['repositories']['wiki'][0]['scan']['critical'] = 3;
        $followup = $this->import([], $log, true);
        $this->assertSame(1, $followup['tickets']['followups']);
        $ticket->getFromDB($wikiTicket['id']);
        $this->assertSame(\CommonITILObject::ASSIGNED, (int) $ticket->fields['status']);
        $this->assertSame(1, countElementsInTable(ITILFollowup::getTable(), [
            'itemtype' => Ticket::class,
            'items_id' => $wikiTicket['id'],
        ]));

        // Seuil « haute » : l'indexeur reçoit son ticket.
        $portainer->update(['id' => $this->portainerId, 'ticket_vuln_severity' => 'high']);
        $high = $this->import([], $log, true);
        $this->assertSame(1, $high['tickets']['created']);
        $this->assertNotNull(VulnTickets::ticketFor($this->services['indexeur']));

        // Ticket clos pour la même image : pas recréé.
        $ticket->update(['id' => $wikiTicket['id'], 'status' => \CommonITILObject::CLOSED]);
        $closed = $this->import([], $log, true);
        $this->assertSame(0, $closed['tickets']['created']);
        // wiki, boutique_api et indexeur : trois tickets en tout, jamais de doublon.
        $this->assertSame(3, countElementsInTable(Ticket::getTable(), ['entities_id' => $this->entityId]));
    }
}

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
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\Score\HealthScore;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceScore;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;
use Migration;
use PHPUnit\Framework\TestCase;

/**
 * Score de santé (#83) dans une vraie instance : données lues en base, fiche, liste, application,
 * configuration, cloisonnement par entité et nombre de requêtes. Données fictives ; assertions sur des
 * codes, jamais sur des libellés traduits (la CI tourne en anglais).
 */
final class ServiceScoreTest extends TestCase
{
    private const CVE = 'CVE-2099-8301';

    private const REGISTRY = 'registre.exemple.test';

    private const XSS = '<script>alert(83)</script>';

    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    private string $managed = '';

    /** @var array<string, mixed> */
    private array $config = [];

    /** @var array<string, mixed> */
    private array $profile = [];

    /** @var list<int> */
    private array $services = [];

    /** @var list<int> */
    private array $appliances = [];

    private int $harborId = 0;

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
        $this->suffix = bin2hex(random_bytes(4));
        $this->profile = $_SESSION['glpiactiveprofile'];
        $this->managed = HarborSettings::text();
        $this->config = \Config::getConfigurationValues(
            Settings::CONTEXT,
            [Settings::ENABLED, ScoreSettings::NAME, ScoreSettings::COLUMN_ADDED]
        );
        $this->entityA = (int) (new \Entity())->add(['name' => 'PHPUnit score A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) (new \Entity())->add(['name' => 'PHPUnit score B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        HarborSettings::save(self::REGISTRY);
        ScoreSettings::restoreDefaults();
        \Config::setConfigurationValues(Settings::CONTEXT, [Settings::ENABLED => 1]);
        $this->resetCaches();
    }

    protected function tearDown(): void
    {
        global $DB;

        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        if ($this->services !== []) {
            $DB->delete(ImageVersion::getTable(), ['plugin_dockerinventory_services_id' => $this->services]);
        }
        foreach ($this->services as $id) {
            (new Service())->delete(['id' => $id], true);
        }
        foreach ($this->appliances as $id) {
            (new Appliance())->delete(['id' => $id], true);
        }
        $DB->delete(ImageScan::getTable(), ['filename' => 'score-' . $this->suffix . '.json']);
        $DB->delete(ExploitSignal::TABLE, ['cve_id' => self::CVE]);
        $DB->delete(LifecycleChecker::MAP_TABLE, ['image' => ['LIKE', self::REGISTRY . '/%']]);
        $DB->delete(LifecycleChecker::CACHE_TABLE, ['product' => 'produit-' . $this->suffix]);
        if ($this->harborId > 0) {
            $DB->delete(HarborArtifact::getTable(), ['plugin_dockerinventory_connections_id' => $this->harborId]);
            (new Connection())->delete(['id' => $this->harborId], true);
        }
        foreach ([$this->entityA, $this->entityB] as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
        HarborSettings::save($this->managed);
        \Config::deleteConfigurationValues(
            Settings::CONTEXT,
            [Settings::ENABLED, ScoreSettings::NAME, ScoreSettings::COLUMN_ADDED]
        );
        \Config::setConfigurationValues(Settings::CONTEXT, $this->config);
        $this->resetCaches();
        $_GET = $_POST = $_REQUEST = [];
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    private function resetCaches(): void
    {
        ServiceScore::resetCache();
        HarborArtifact::resetCache();
        ExploitSignal::resetCache();
        LifecycleChecker::reset();
    }

    /**
     * @param array<string, mixed> $values
     */
    private function service(string $name, array $values = []): int
    {
        $id = (int) (new Service())->add($values + [
            'name'        => $name . '-' . $this->suffix,
            'service_uid' => $name . '-' . $this->suffix,
            'entities_id' => $this->entityA,
            'image'       => $this->image($name),
            'tag'         => '1.0.0',
        ]);
        $this->assertGreaterThan(0, $id);
        $this->services[] = $id;

        return $id;
    }

    private function image(string $name): string
    {
        return self::REGISTRY . '/score/' . $name . '-' . $this->suffix;
    }

    /**
     * @param array<string, int> $counts
     */
    private function scan(string $name, array $counts = [], int $days = 1, ?int $entityId = null): void
    {
        global $DB;

        $DB->insert(ImageScan::getTable(), $counts + [
            'name'        => $this->image($name) . ':1.0.0',
            'entities_id' => $entityId ?? $this->entityA,
            'image'       => $this->image($name),
            'image_key'   => WudMapper::referenceKey($this->image($name)),
            'tag'         => '1.0.0',
            'scanner'     => 'trivy',
            'total'       => array_sum($counts),
            'findings'    => (string) json_encode([['id' => self::CVE, 'severity' => 'medium']]),
            'filename'    => 'score-' . $this->suffix . '.json',
            'scan_date'   => date('Y-m-d H:i:s', strtotime('-' . $days . ' days')),
        ]);
    }

    private function version(int $serviceId, string $name, string $gap, string $latest): void
    {
        global $DB;

        $DB->insert(ImageVersion::getTable(), [
            'entities_id'                        => $this->entityA,
            'plugin_dockerinventory_services_id' => $serviceId,
            'image'                              => $this->image($name),
            'deployed_tag'                       => '1.0.0',
            'latest_tag'                         => $latest,
            'gap'                                => $gap,
            'source'                             => ImageVersion::SOURCE_REGISTRY,
        ]);
    }

    /**
     * Cycle de vie fictif de l'image : branche 1 terminée à cette date.
     */
    private function lifecycle(string $name, string $eol): void
    {
        global $DB;

        $product = 'produit-' . $this->suffix;
        $DB->insert(LifecycleChecker::MAP_TABLE, ['image' => $this->image($name), 'product' => $product]);
        if (countElementsInTable(LifecycleChecker::CACHE_TABLE, ['product' => $product]) === 0) {
            $DB->insert(LifecycleChecker::CACHE_TABLE, [
                'product'      => $product,
                'cycles'       => (string) json_encode([
                    ['cycle' => '1', 'codename' => '', 'eol' => $eol, 'latest' => '1.0.0'],
                ]),
                'date_checked' => date('Y-m-d H:i:s'),
                'date_success' => date('Y-m-d H:i:s'),
            ]);
        }
        LifecycleChecker::reset();
    }

    /**
     * @return array<string, mixed>|null
     */
    private function scoreOf(int $id): ?array
    {
        $this->resetCaches();
        $service = new Service();
        $this->assertTrue($service->getFromDB($id));

        return ServiceScore::forServices([$id => $service->fields])[$id] ?? null;
    }

    /**
     * @param array<string, mixed> $score
     * @return array<string, string>
     */
    private static function levels(array $score): array
    {
        return array_map(static fn (array $row): string => $row['level'], $score['criteria']);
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

    public function testKnownProblemsLowerTheGrade(): void
    {
        global $DB;

        $id = $this->service('complet');
        $this->scan('complet');
        $this->version($id, 'complet', 'none', '1.0.0');
        $this->lifecycle('complet', date('Y-m-d', strtotime('+3 years')));
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame(['A', 100, 100], [$score['grade'], $score['score'], $score['coverage']]);

        // La même CVE entre au catalogue KEV : faille exploitée, quelle que soit sa gravité.
        $DB->insert(ExploitSignal::TABLE, ['cve_id' => self::CVE, 'is_kev' => 1, 'kev_name' => 'Faille fictive']);
        $DB->update(ImageVersion::getTable(), ['gap' => 'major', 'latest_tag' => '2.0.0'], [
            'plugin_dockerinventory_services_id' => $id,
        ]);
        $DB->update(LifecycleChecker::CACHE_TABLE, ['cycles' => (string) json_encode([
            ['cycle' => '1', 'codename' => '', 'eol' => '2020-01-01', 'latest' => '1.0.0'],
        ])], ['product' => 'produit-' . $this->suffix]);
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame(['F', 20], [$score['grade'], $score['score']]);
        $this->assertSame([
            HealthScore::VULNERABILITIES => HealthScore::LEVEL_KEV,
            HealthScore::EOL             => 'eol',
            HealthScore::VERSION         => 'major',
            HealthScore::REGISTRY        => 'managed',
            HealthScore::TAG             => HealthScore::LEVEL_VERSIONED,
            HealthScore::RUNTIME         => '',
        ], self::levels($score));

        // Explication : le plus coûteux d'abord, avec un conseil pour chaque perte.
        $present = ServiceScore::present($score);
        $this->assertSame(
            [HealthScore::VULNERABILITIES, HealthScore::EOL, HealthScore::VERSION],
            array_slice(array_column($present['criteria'], 'code'), 0, 3)
        );
        $this->assertCount(3, $present['losses']);
        foreach ($present['criteria'] as $row) {
            $this->assertNotSame('', $row['finding'], $row['code']);
            $this->assertSame($row['state'] === HealthScore::STATE_LOSS, $row['advice'] !== '', $row['code']);
        }
        $this->assertStringContainsString('2.0.0', $present['criteria'][2]['value']);
    }

    public function testMissingDataIsNeverAGoodGrade(): void
    {
        // Registre maîtrisé et version précise, rien d'autre : non évalué, pas un A.
        $id = $this->service('inconnu');
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame(['', null, 20], [$score['grade'], $score['score'], $score['coverage']]);
        foreach (ServiceScore::present($score)['criteria'] as $row) {
            $this->assertNotSame('', $row['finding'], $row['code']);
            $this->assertSame($row['state'] === HealthScore::STATE_MISSING, $row['advice'] !== '', $row['code']);
        }

        // Image non transmise (agent GLPI) : aucun critère connu.
        $agent = $this->scoreOf($this->service('agent', ['image' => '', 'tag' => '']));
        $this->assertNotNull($agent);
        $this->assertSame(['', 0], [$agent['grade'], $agent['coverage']]);
        $this->assertNotSame('', ServiceScore::present($agent)['criteria'][0]['finding']);

        // Service retiré : pas de score.
        $this->assertNull($this->scoreOf($this->service('retire', ['is_retired' => 1])));
    }

    public function testOldCleanScanDoesNotCount(): void
    {
        $id = $this->service('ancien');
        $this->scan('ancien', [], ImageScan::STALE_DAYS + 5);
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame('', self::levels($score)[HealthScore::VULNERABILITIES]);
        $this->assertSame('stale_scan', $score['reasons'][HealthScore::VULNERABILITIES]);

        // Ancienne, mais avec une faille haute : elle compte.
        $risky = $this->service('ancien-grave');
        $this->scan('ancien-grave', ['high' => 2], ImageScan::STALE_DAYS + 5);
        $score = $this->scoreOf($risky);
        $this->assertNotNull($score);
        $this->assertSame('high', self::levels($score)[HealthScore::VULNERABILITIES]);
    }

    public function testGradeIsLimitedToBEverywhereWithoutARecentScan(): void
    {
        $appliance = (int) (new Appliance())->add([
            'name' => 'limite-' . $this->suffix, 'entities_id' => $this->entityA,
        ]);
        $this->appliances[] = $appliance;
        $ids = [];
        // Analysé avec un correctif de retard : A et 96 ; jamais analysé et analyse ancienne : B et 100.
        foreach (['analyse' => 'patch', 'jamais' => 'none', 'perime' => 'none'] as $name => $gap) {
            $ids[$name] = $this->service($name, ['appliances_id' => $appliance]);
            $this->version($ids[$name], $name, $gap, '1.0.1');
            $this->lifecycle($name, date('Y-m-d', strtotime('+3 years')));
        }
        $this->scan('analyse');
        $this->scan('perime', [], ImageScan::STALE_DAYS + 5);
        $expected = ['analyse' => ['A', 96, false], 'jamais' => ['B', 100, true], 'perime' => ['B', 100, true]];
        foreach ($expected as $name => $is) {
            $score = $this->scoreOf($ids[$name]);
            $this->assertNotNull($score);
            $this->assertSame($is, [$score['grade'], $score['score'], $score['capped']], $name);
            $item = new Service();
            $this->assertTrue($item->getFromDB($ids[$name]));
            $form = $this->render(static fn () => $item->showForm($ids[$name]));
            $this->assertSame($is[2], str_contains($form, 'data-dockerinventory-score-limit="1"'), $name);
        }

        $application = new Appliance();
        $this->assertTrue($application->getFromDB($appliance));
        $tab = $this->render(static fn () => Service::displayTabContentForItem($application));
        $this->assertStringContainsString('data-dockerinventory-appliance-score="B"', $tab);

        // Résumé de la liste : les notes limitées comptent en B.
        \Session::changeActiveEntities($this->entityA, false);
        $this->resetCaches();
        $counts = array_column(ServiceScore::overview()['grades'], 'count', 'grade');
        $this->assertSame([1, 2], [$counts['A'], $counts['B']]);
    }

    public function testTagsAndRegistries(): void
    {
        $expected = [
            'latest'   => [['tag' => 'latest'], HealthScore::LEVEL_LATEST, 'managed'],
            'stable'   => [['tag' => 'stable'], HealthScore::LEVEL_UNVERSIONED, 'managed'],
            'epingle'  => [['tag' => '', 'digest' => 'sha256:' . str_repeat('a', 64)], 'versioned', 'managed'],
            'sans-tag' => [['tag' => ''], '', 'managed'],
            'hub'      => [['image' => 'nginx', 'tag' => '1.27.0'], HealthScore::LEVEL_VERSIONED, 'unmanaged'],
        ];
        foreach ($expected as $name => [$values, $tag, $registry]) {
            $score = $this->scoreOf($this->service($name, $values));
            $this->assertNotNull($score);
            $this->assertSame($tag, self::levels($score)[HealthScore::TAG], $name);
            $this->assertSame($registry, self::levels($score)[HealthScore::REGISTRY], $name);
        }
    }

    public function testHarborScanCountsAndKeepsTheWorstOfBothSources(): void
    {
        global $DB;

        $this->harborId = (int) (new Connection())->add([
            'name'          => 'Harbor score ' . $this->suffix,
            'type'          => Connection::TYPE_HARBOR,
            'entities_id'   => $this->entityA,
            'url'           => 'https://' . self::REGISTRY,
            'registry_host' => self::REGISTRY,
            'username'      => 'robot$lecture',
            'api_key'       => 'mot_de_passe_fictif',
        ]);
        $this->assertGreaterThan(0, $this->harborId);
        $id = $this->service('harbor');
        $DB->insert(HarborArtifact::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->harborId,
            'entities_id' => $this->entityA,
            'project'     => 'score',
            'repository'  => 'score/harbor-' . $this->suffix,
            'digest'      => 'sha256:' . str_repeat('b', 64),
            'tags'        => '1.0.0',
            'scan_status' => 'success',
            'scan_time'   => date('Y-m-d H:i:s'),
            'critical'    => 1,
            'total'       => 1,
        ]);
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame('critical', self::levels($score)[HealthScore::VULNERABILITIES]);

        $this->scan('harbor', ['low' => 3]);
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame('critical', self::levels($score)[HealthScore::VULNERABILITIES]);

        // Analyse Harbor en échec : seule l'analyse importée compte.
        $DB->update(HarborArtifact::getTable(), ['scan_status' => 'error'], [
            'plugin_dockerinventory_connections_id' => $this->harborId,
        ]);
        $score = $this->scoreOf($id);
        $this->assertNotNull($score);
        $this->assertSame('low', self::levels($score)[HealthScore::VULNERABILITIES]);
    }

    public function testScoreNeverRevealsAnotherEntity(): void
    {
        $visible = $this->service('visible');
        $hidden = $this->service('cache', ['entities_id' => $this->entityB]);
        $this->scan('cache', ['critical' => 1], 1, $this->entityB);
        // Analyse de l'image du service visible, dans une entité que la personne ne lit pas.
        $this->scan('visible', ['critical' => 1], 1, $this->entityB);
        $rows = [];
        foreach ([$visible, $hidden] as $id) {
            $service = new Service();
            $this->assertTrue($service->getFromDB($id));
            $rows[$id] = $service->fields;
        }
        $this->resetCaches();
        $this->assertSame([$visible, $hidden], array_keys(ServiceScore::forServices($rows)));

        \Session::changeActiveEntities($this->entityA, false);
        $this->resetCaches();
        $this->assertFalse((new Service())->can($hidden, READ));
        $scores = ServiceScore::forServices($rows);
        $this->assertSame([$visible], array_keys($scores));
        $this->assertSame('', self::levels($scores[$visible])[HealthScore::VULNERABILITIES]);
        $this->assertSame([$visible], array_keys(ServiceScore::all()));
        $this->assertSame(1, ServiceScore::overview()['total']);
        $appliance = ServiceScore::forAppliance($rows)['appliance'];
        $this->assertNotNull($appliance);
        $this->assertSame(1, $appliance['total']);
        // Sur l'adresse de la fiche : en mode debug, la page contient aussi les requêtes SQL du test.
        $list = $this->open('front/service.php');
        $this->assertStringContainsString('service.form.php?id=' . $visible, $list);
        $this->assertStringNotContainsString('service.form.php?id=' . $hidden, $list);
        // Colonne de la liste : rien pour un service non lisible, même demandé par son identifiant.
        $column = ['searchopt' => ['datatype' => 'specific']];
        $this->assertSame('-', Service::getSpecificValueToDisplay('id', ['id' => $hidden], $column));

        // Sans le droit de lecture des services : rien.
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->resetCaches();
        $this->assertSame([], ServiceScore::forServices($rows));
        $this->assertSame(['appliance' => null, 'services' => []], ServiceScore::forAppliance($rows));
    }

    public function testNumberOfQueriesDoesNotDependOnTheNumberOfServices(): void
    {
        $count = function (): int {
            $this->resetCaches();
            $before = self::queries();
            ServiceScore::overview();

            return self::queries() - $before;
        };
        for ($i = 0; $i < 2; $i++) {
            $this->scan('lot' . $i);
            $this->version($this->service('lot' . $i), 'lot' . $i, 'minor', '1.1.0');
        }
        $few = $count();
        for ($i = 2; $i < 20; $i++) {
            $this->scan('lot' . $i);
            $this->version($this->service('lot' . $i), 'lot' . $i, 'minor', '1.1.0');
        }
        $this->assertSame($few, $count());
    }

    /**
     * Requêtes SELECT de la connexion à la base depuis son ouverture.
     */
    private static function queries(): int
    {
        global $DB;

        // Même commande sous MySQL et MariaDB, qui rangent ces compteurs dans des tables différentes.
        $result = $DB->doQuery("SHOW SESSION STATUS LIKE 'Com_select'");
        self::assertInstanceOf(\mysqli_result::class, $result);
        $row = $result->fetch_assoc();
        self::assertIsArray($row);

        return (int) $row['Value'];
    }

    public function testFormListAndApplianceShowTheScore(): void
    {
        $appliance = (int) (new Appliance())->add([
            'name' => 'application-' . $this->suffix, 'entities_id' => $this->entityA,
        ]);
        $this->appliances[] = $appliance;
        $good = $this->service('sain', ['appliances_id' => $appliance]);
        $bad = $this->service('fragile', [
            'appliances_id' => $appliance,
            'name'          => 'fragile' . self::XSS . $this->suffix,
            'stack_name'    => 'pile' . self::XSS,
            'tag'           => '1.0.0',
        ]);
        foreach (['sain' => $good, 'fragile' => $bad] as $name => $id) {
            $this->scan($name, $name === 'fragile' ? ['critical' => 1] : []);
            $this->version($id, $name, $name === 'fragile' ? 'major' : 'none', '2.0.0' . self::XSS);
        }
        $this->resetCaches();

        $item = new Service();
        $this->assertTrue($item->getFromDB($bad));
        $form = $this->render(static fn () => $item->showForm($bad));
        // Critères connus : 40 + 15 + 10 + 10 = 75 ; perdus : 55 ; score 27, note F.
        $this->assertStringContainsString('data-dockerinventory-score="F"', $form);
        $this->assertStringContainsString('(27/100)', $form);
        foreach (
            ['vulnerabilities' => 'loss', 'version' => 'loss', 'eol' => 'missing', 'registry' => 'ok'] as $code => $is
        ) {
            $this->assertStringContainsString(
                'data-dockerinventory-criterion="' . $code . '" data-dockerinventory-state="' . $is . '"',
                $form
            );
        }

        $application = new Appliance();
        $this->assertTrue($application->getFromDB($appliance));
        $tab = $this->render(static fn () => Service::displayTabContentForItem($application));
        $this->assertStringContainsString('data-dockerinventory-appliance-score="F"', $tab);
        $this->assertStringContainsString('data-dockerinventory-score="A"', $tab);

        \Session::changeActiveEntities($this->entityA, false);
        $this->resetCaches();
        $list = $this->open('front/service.php');
        $this->assertStringContainsString('data-dockerinventory-score-summary="2"', $list);
        $this->assertStringContainsString('data-dockerinventory-score="F"', $list);
        foreach (['fiche' => $form, 'application' => $tab, 'liste' => $list] as $where => $html) {
            $this->assertStringNotContainsString(self::XSS, $html, $where);
        }
        $cell = Service::getSpecificValueToDisplay(
            'id',
            ['id' => $bad],
            ['searchopt' => ['datatype' => 'specific']]
        );
        $this->assertStringContainsString('data-dockerinventory-score="F"', $cell);
        // L'option « ID » garde son affichage ordinaire.
        $this->assertStringNotContainsString(
            'data-dockerinventory-score',
            (string) Service::getSpecificValueToDisplay('id', ['id' => $bad], ['searchopt' => ['datatype' => 'number']])
        );
    }

    public function testSettingsAreSavedRefusedAndRestored(): void
    {
        $page = $this->open('front/config.php', ['tab' => 'score']);
        foreach (array_keys(HealthScore::LOSS) as $criterion) {
            $this->assertStringContainsString('name="weights[' . $criterion . ']"', $page);
        }
        $this->assertStringContainsString('name="thresholds[E]"', $page);
        $this->assertStringContainsString('name="min_coverage"', $page);

        $values = ScoreSettings::defaults();
        $values['weights'][HealthScore::EOL] = 80;
        $values['min_coverage'] = 10;
        $this->post(['save_score' => 1] + $values);
        ScoreSettings::reset();
        $this->assertSame($values, ScoreSettings::get());
        // Moins de données exigées : le même service reçoit une note, au mieux B sans analyse.
        $score = $this->scoreOf($this->service('peu'));
        $this->assertNotNull($score);
        $this->assertSame(['B', 100, true], [$score['grade'], $score['score'], $score['capped']]);

        // Seuils non décroissants : tout est refusé, les réglages restent.
        $wrong = ['A' => 10, 'B' => 50, 'C' => 3, 'D' => 2, 'E' => 1];
        $this->post(['save_score' => 1, 'thresholds' => $wrong] + $values);
        ScoreSettings::reset();
        $this->assertSame($values, ScoreSettings::get());

        $this->post(['reset_score' => 1]);
        ScoreSettings::reset();
        $this->assertSame(ScoreSettings::defaults(), ScoreSettings::get());

        // Valeur illisible en base : réglages par défaut.
        \Config::setConfigurationValues(Settings::CONTEXT, [ScoreSettings::NAME => '{"weights":1}']);
        ScoreSettings::reset();
        $this->assertSame(ScoreSettings::defaults(), ScoreSettings::get());
    }

    /**
     * @param array<string, mixed> $post
     */
    private function post(array $post): void
    {
        $_POST = $post;
        try {
            $this->open('front/config.php');
            $this->fail('Pas de redirection.');
        } catch (\Glpi\Exception\RedirectException $e) {
            $this->assertStringContainsString('tab=score', (string) $e->getResponse()->headers->get('Location'));
        } finally {
            $_POST = [];
        }
    }

    public function testColumnIsAddedOnceToTheDefaultDisplay(): void
    {
        global $DB;

        $table = \DisplayPreference::getTable();
        $criteria = ['itemtype' => Service::class, 'users_id' => 0];
        $option = $criteria + ['num' => ServiceScore::SEARCH_OPTION];
        $saved = iterator_to_array($DB->request(['FROM' => $table, 'WHERE' => $criteria]), false);
        $install = static fn (): bool => (new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION));
        try {
            $DB->delete($table, $option);
            \Config::deleteConfigurationValues(Settings::CONTEXT, [ScoreSettings::COLUMN_ADDED]);
            $this->assertTrue($install());
            $this->assertSame(1, countElementsInTable($table, $option));
            // Retirée par l'administrateur : elle ne revient pas à la mise à jour suivante.
            $DB->delete($table, $option);
            $this->assertTrue($install());
            $this->assertSame(0, countElementsInTable($table, $option));
        } finally {
            $DB->delete($table, $criteria);
            foreach ($saved as $row) {
                $DB->insert($table, $row);
            }
        }
    }
}

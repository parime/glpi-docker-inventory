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

use CronTask;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\Digest\DigestRules;
use GlpiPlugin\Dockerinventory\Digest\DigestSettings;
use GlpiPlugin\Dockerinventory\Digest\FactCollector;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Install\DigestNotification;
use GlpiPlugin\Dockerinventory\Install\NotificationSeeder;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\NotificationTargetDigest;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;
use Notification;
use PHPUnit\Framework\TestCase;
use QueuedNotification;
use User;

/**
 * Récapitulatif périodique (#86) contre la vraie base : constats par entité, message mis en file
 * d'attente pour les seuls comptes autorisés, rien au deuxième passage, aperçu sans écriture.
 * Assertions sur des valeurs, jamais sur des libellés traduits.
 */
final class DigestTest extends TestCase
{
    private const SUPER_ADMIN = 4;

    private string $suffix = '';

    /** @var array<string, int> */
    private array $entities = [];

    /** @var list<int> */
    private array $services = [];

    /** @var array<string, int> */
    private array $users = [];

    /** @var array<string, mixed> */
    private array $config = [];

    /** @var array<string, mixed> */
    private array $cfg = [];

    private int $harbor = 0;

    /** @var list<array<string, mixed>> Mémoire des entités de l'instance, rendue après le test. */
    private array $digests = [];

    protected function setUp(): void
    {
        global $CFG_GLPI, $DB;

        $this->suffix = bin2hex(random_bytes(4));
        $this->config = \Config::getConfigurationValues(Settings::CONTEXT);
        foreach (['use_notifications', 'notifications_mailing', 'url_base'] as $name) {
            $this->cfg[$name] = $CFG_GLPI[$name] ?? null;
        }
        $CFG_GLPI['use_notifications'] = 1;
        $CFG_GLPI['notifications_mailing'] = 1;
        $CFG_GLPI['url_base'] = 'https://glpi.exemple.test';
        $this->digests = array_values(iterator_to_array($DB->request(['FROM' => Digest::getTable()])));
        DigestSettings::uninstall();
        foreach (['a', 'b'] as $letter) {
            $this->entities[$letter] = (int) (new \Entity())->add([
                'name' => 'PHPUnit récapitulatif ' . $letter . ' ' . $this->suffix, 'entities_id' => 0,
            ]);
            $this->assertGreaterThan(0, $this->entities[$letter]);
        }
        \Session::changeActiveEntities(0, true);
        LifecycleChecker::reset();
    }

    protected function tearDown(): void
    {
        global $CFG_GLPI, $DB;

        foreach ($this->services as $id) {
            $DB->delete(ImageVersion::getTable(), ['plugin_dockerinventory_services_id' => $id]);
            (new Service())->delete(['id' => $id], true);
        }
        $DB->delete(ImageVersion::getTable(), ['image' => ['LIKE', '%' . $this->suffix . '%']]);
        $DB->delete(ImageScan::getTable(), ['filename' => 'digest-' . $this->suffix . '.json']);
        $DB->delete(LifecycleChecker::MAP_TABLE, ['product' => 'produit-' . $this->suffix]);
        $DB->delete(LifecycleChecker::CACHE_TABLE, ['product' => 'produit-' . $this->suffix]);
        if ($this->harbor > 0) {
            $DB->delete(HarborArtifact::getTable(), ['plugin_dockerinventory_connections_id' => $this->harbor]);
            (new Connection())->delete(['id' => $this->harbor], true);
        }
        $DB->delete(QueuedNotification::getTable(), ['itemtype' => Digest::class]);
        $DB->delete(Digest::getTable(), ['id' => ['>', 0]]);
        foreach ($this->digests as $row) {
            $DB->insert(Digest::getTable(), $row);
        }
        foreach ($this->users as $id) {
            (new User())->delete(['id' => $id], true);
        }
        foreach ($this->entities as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
        DigestSettings::uninstall();
        \Config::setConfigurationValues(Settings::CONTEXT, $this->config);
        foreach ($this->cfg as $name => $value) {
            $CFG_GLPI[$name] = $value;
        }
        LifecycleChecker::reset();
        HarborArtifact::resetCache();
        \Session::changeActiveEntities(0, true);
    }

    /**
     * @param array<string, mixed> $values
     */
    private function service(string $name, string $entity = 'a', array $values = []): int
    {
        $id = (int) (new Service())->add($values + [
            'name'        => $name . '-' . $this->suffix,
            'service_uid' => $name . '-' . $this->suffix,
            'entities_id' => $this->entities[$entity],
            'stack_name'  => 'boutique',
            'image'       => 'exemple/' . $name . '-' . $this->suffix,
            'tag'         => '1.0',
        ]);
        $this->assertGreaterThan(0, $id);
        $this->services[] = $id;

        return $id;
    }

    /**
     * @param array<string, string> $findings Identifiant => gravité.
     */
    private function scan(string $name, array $findings, string $entity = 'a'): void
    {
        global $DB;

        $image = 'exemple/' . $name . '-' . $this->suffix;
        $where = ['entities_id' => $this->entities[$entity], 'image_key' => WudMapper::referenceKey($image)];
        $rows = [];
        foreach ($findings as $id => $severity) {
            $rows[] = ['id' => $id, 'severity' => $severity];
        }
        $DB->delete(ImageScan::getTable(), $where);
        $DB->insert(ImageScan::getTable(), $where + [
            'name'     => $image,
            'image'    => $image,
            'tag'      => '1.0',
            'filename' => 'digest-' . $this->suffix . '.json',
            'findings' => json_encode($rows),
        ]);
    }

    private function majorVersion(int $serviceId, string $latest, string $entity = 'a', string $containers = ''): void
    {
        global $DB;

        $where = ['plugin_dockerinventory_services_id' => $serviceId, 'containers' => $containers];
        $DB->delete(ImageVersion::getTable(), $where + ['image' => 'exemple/v-' . $this->suffix]);
        $DB->insert(ImageVersion::getTable(), $where + [
            'container_uid' => $containers,
            'entities_id'   => $this->entities[$entity],
            'image'         => 'exemple/v-' . $this->suffix,
            'deployed_tag'  => '1.0',
            'latest_tag'    => $latest,
            'gap'           => 'major',
        ]);
    }

    private function user(string $name, string $entity): int
    {
        $id = (int) (new User())->add([
            'name'          => $name . '-' . $this->suffix,
            '_useremails'   => [-1 => $name . '-' . $this->suffix . '@exemple.test'],
            '_profiles_id'  => self::SUPER_ADMIN,
            '_entities_id'  => $this->entities[$entity],
            '_is_recursive' => 0,
        ]);
        $this->assertGreaterThan(0, $id);
        $this->users[$name] = $id;

        return $id;
    }

    /**
     * Messages en attente adressés à un compte du test.
     *
     * @return list<array<string, mixed>>
     */
    private function mails(string $user): array
    {
        global $DB;

        return array_values(iterator_to_array($DB->request([
            'FROM'  => QueuedNotification::getTable(),
            'WHERE' => ['itemtype' => Digest::class, 'recipient' => $user . '-' . $this->suffix . '@exemple.test'],
            'ORDER' => 'id',
        ])));
    }

    /**
     * Constats d'une entité, par rubrique.
     *
     * @return array<string, list<string>> Rubrique => clés.
     */
    private function keys(string $entity, string $since = '2000-01-01'): array
    {
        $keys = [];
        foreach ((new FactCollector(DigestRules::SECTIONS))->collect($this->entities[$entity], $since) as $fact) {
            $keys[$fact['section']][] = $fact['key'];
        }

        return $keys;
    }

    public function testFactsOfEachSectionStayInTheirEntity(): void
    {
        global $DB;

        $vulnerable = $this->service('vuln');
        $this->scan('vuln', ['CVE-2026-0001' => 'critical', 'CVE-2026-0002' => 'high', 'CVE-2026-0003' => 'low']);
        // Même image dans une autre entité, sans analyse visible depuis celle-ci.
        $this->service('vuln-b', 'b', ['image' => 'exemple/vuln-' . $this->suffix]);
        $outdated = $this->service('version');
        $this->majorVersion($outdated, '2.1');
        $this->majorVersion(0, '3.0', 'b', 'conteneur-seul');
        $retired = $this->service('retire', 'a', ['is_retired' => 1, 'date_retired' => '2026-03-05 10:00:00']);
        $this->majorVersion($retired, '9.0');
        Settings::save(true, 90);
        $ending = $this->service('fin');
        $product = 'produit-' . $this->suffix;
        $DB->insert(LifecycleChecker::MAP_TABLE, ['image' => 'exemple/fin-' . $this->suffix, 'product' => $product]);
        $DB->insert(LifecycleChecker::CACHE_TABLE, [
            'product'      => $product,
            'cycles'       => json_encode([
                ['cycle' => '1', 'codename' => '', 'eol' => '2020-01-01', 'latest' => '1.0.9'],
            ]),
            'date_success' => $_SESSION['glpi_currenttime'],
        ]);
        LifecycleChecker::reset();

        $this->assertSame([
            DigestRules::SECTION_VULNERABILITIES => [
                'v:' . $vulnerable . ':CVE-2026-0001', 'v:' . $vulnerable . ':CVE-2026-0002',
            ],
            DigestRules::SECTION_VERSIONS => ['m:' . $outdated . ':exemple/v-' . $this->suffix . ':2'],
            DigestRules::SECTION_EOL      => ['e:' . $ending . ':' . $product . ':1:eol'],
            DigestRules::SECTION_RETIRED  => ['r:' . $retired . ':2026-03-05 10:00:00'],
        ], $this->keys('a'));
        $this->assertSame(
            [DigestRules::SECTION_VERSIONS => ['m:0:exemple/v-' . $this->suffix . ':3']],
            $this->keys('b')
        );
        $this->assertArrayNotHasKey(DigestRules::SECTION_RETIRED, $this->keys('a', '2026-03-06'));

        // Rubriques choisies seulement ; aucune entité : rien.
        $collector = new FactCollector([DigestRules::SECTION_RETIRED], [$this->entities['a']]);
        $this->assertSame([$this->entities['a']], $collector->entities());
        $this->assertCount(1, $collector->collect($this->entities['a'], '2026-01-01'));
        $this->assertSame([], (new FactCollector(DigestRules::SECTIONS, []))->entities());

        // Chaque ligne a un texte, avec les valeurs du constat.
        $facts = (new FactCollector(DigestRules::SECTIONS))->collect($this->entities['a'], '2026-01-01');
        $sections = Digest::present(DigestRules::lines($facts, []));
        $this->assertStringContainsString('CVE-2026-0001', $sections['vulnerabilities']['rows'][0]['detail']);
        $this->assertStringContainsString('2.1', $sections['versions']['rows'][0]['detail']);
        $this->assertStringContainsString($product, $sections['eol']['rows'][0]['detail']);
        $this->assertStringContainsString('2026', $sections['retired']['rows'][0]['detail']);
        $this->assertStringStartsWith('https://glpi.exemple.test/', $sections['retired']['rows'][0]['url']);
    }

    public function testHarborCountsAreUsedWithoutAnImportedScan(): void
    {
        global $DB;

        $this->harbor = (int) (new Connection())->add([
            'name'          => 'Harbor PHPUnit ' . $this->suffix,
            'type'          => Connection::TYPE_HARBOR,
            'entities_id'   => $this->entities['a'],
            'url'           => 'https://harbor-' . $this->suffix . '.exemple.test',
            'registry_host' => 'harbor-' . $this->suffix . '.exemple.test',
            'username'      => 'robot',
            'api_key'       => 'cle_fictive',
        ]);
        $this->assertGreaterThan(0, $this->harbor);
        $digest = 'sha256:' . str_repeat('a', 64);
        $id = $this->service('harbor', 'a', [
            'image' => 'harbor-' . $this->suffix . '.exemple.test/outils/wiki', 'digest' => $digest,
        ]);
        $DB->insert(HarborArtifact::getTable(), [
            'entities_id' => $this->entities['a'], 'plugin_dockerinventory_connections_id' => $this->harbor,
            'project' => 'outils', 'repository' => 'outils/wiki', 'digest' => $digest, 'tags' => '1.0',
            'scan_status' => 'success', 'critical' => 2, 'high' => 4,
        ]);

        $facts = (new FactCollector(DigestRules::SECTIONS))->collect($this->entities['a'], '2026-01-01');
        $this->assertSame(['h:' . $id], array_column($facts, 'key'));
        $this->assertSame([2, 4], $facts[0]['counts'] ?? null);
        $known = DigestRules::decode('{"h:' . $id . '":{"d":"2026-03-01","n":[1,4]}}');
        $detail = Digest::detail(DigestRules::lines(DigestRules::fresh($facts, $known), $known)['vulnerabilities'][0]);
        $this->assertMatchesRegularExpression('/2.*4.*1.*4/', $detail);

        // Analyse en cours : ses nombres ne valent rien.
        $DB->update(
            HarborArtifact::getTable(),
            ['scan_status' => 'running', 'critical' => 0],
            ['plugin_dockerinventory_connections_id' => $this->harbor]
        );
        $this->assertSame([], $this->keys('a'));
    }

    public function testDigestIsQueuedOnceForAuthorizedAccountsOnly(): void
    {
        $this->user('lecteur-a', 'a');
        $this->user('lecteur-b', 'b');
        $this->service('vuln');
        $this->scan('vuln', ['CVE-2026-0001' => 'critical']);

        $this->assertGreaterThanOrEqual(1, Digest::send());
        $mails = $this->mails('lecteur-a');
        $this->assertCount(1, $mails);
        $this->assertSame([], $this->mails('lecteur-b'));
        foreach (['body_html', 'body_text'] as $field) {
            $body = (string) $mails[0][$field];
            $this->assertStringContainsString('vuln-' . $this->suffix, $body, $field);
            $this->assertStringContainsString('CVE-2026-0001', $body, $field);
            // Toutes les balises et conditions sont résolues ; rubriques vides absentes.
            $this->assertStringNotContainsString('##', $body, $field);
        }
        $this->assertSame(1, substr_count((string) $mails[0]['body_html'], '<h3>'));

        // Tâche relancée : rien de nouveau, aucun message de plus.
        Digest::send();
        $this->assertCount(1, $this->mails('lecteur-a'));

        // Une seule vulnérabilité de plus : elle seule est annoncée.
        $this->scan('vuln', ['CVE-2026-0001' => 'critical', 'CVE-2026-0009' => 'high']);
        Digest::send();
        $mails = $this->mails('lecteur-a');
        $this->assertCount(2, $mails);
        $this->assertStringContainsString('CVE-2026-0009', (string) $mails[1]['body_text']);
        $this->assertStringNotContainsString('CVE-2026-0001', (string) $mails[1]['body_text']);
    }

    public function testRecipientNeedsTheRightInTheEntity(): void
    {
        $id = $this->user('lecteur-a', 'a');
        $digest = new Digest();
        $digest->fields = ['id' => 0, 'entities_id' => $this->entities['a']];
        $target = new NotificationTargetDigest($this->entities['a'], Digest::EVENT_DIGEST, $digest);
        $this->assertArrayHasKey(Digest::EVENT_DIGEST, $target->getEvents());
        $this->assertTrue($target->validateSendTo(Digest::EVENT_DIGEST, ['users_id' => $id], true));
        $this->assertFalse($target->validateSendTo(Digest::EVENT_DIGEST, ['email' => 'x@exemple.test'], true));
        $digest->fields['entities_id'] = $this->entities['b'];
        $this->assertFalse($target->validateSendTo(Digest::EVENT_DIGEST, ['users_id' => $id], true));
    }

    public function testCronFollowsTheSettings(): void
    {
        global $CFG_GLPI;

        $this->user('lecteur-a', 'a');
        $this->service('vuln');
        $this->scan('vuln', ['CVE-2026-0001' => 'critical']);
        $task = new CronTask();
        $this->assertTrue($task->getFromDBbyName(Digest::class, Digest::CRON_NAME));
        $this->assertNotSame('', Digest::cronInfo(Digest::CRON_NAME)['description']);

        // Désactivé par défaut.
        $this->assertFalse(DigestSettings::get()['enabled']);
        $this->assertSame(0, Digest::cronServicedigest($task));
        $this->assertSame([], $this->mails('lecteur-a'));

        // Notifications de GLPI désactivées : rien n'est retenu comme annoncé.
        $this->assertTrue(DigestSettings::save(true, DigestRules::PERIOD_DAILY, DigestRules::SECTIONS));
        $CFG_GLPI['use_notifications'] = 0;
        $this->assertSame(0, Digest::cronServicedigest($task));
        $this->assertSame('', DigestSettings::get()['last_run']);
        $CFG_GLPI['use_notifications'] = 1;

        $this->assertSame(1, Digest::cronServicedigest($task));
        $this->assertCount(1, $this->mails('lecteur-a'));
        $this->assertNotSame('', DigestSettings::get()['last_run']);

        // Période pas encore écoulée, même avec du nouveau.
        $this->scan('vuln', ['CVE-2026-0002' => 'critical']);
        $this->assertSame(0, Digest::cronServicedigest($task));
        $this->assertCount(1, $this->mails('lecteur-a'));
    }

    public function testSettingsAreValidated(): void
    {
        $this->assertSame(
            ['enabled' => false, 'period' => 'weekly', 'sections' => DigestRules::SECTIONS, 'last_run' => ''],
            DigestSettings::get()
        );
        $this->assertFalse(DigestSettings::save(true, 'daily', ['inconnue', ['x']]));
        $this->assertFalse(DigestSettings::get()['enabled']);
        $this->assertTrue(DigestSettings::save(true, 'inconnue', ['retired', 'eol', 'x']));
        $settings = DigestSettings::get();
        $this->assertSame(['weekly', ['eol', 'retired']], [$settings['period'], $settings['sections']]);
        $this->assertSame(array_keys(DigestRules::PERIODS), array_keys(Digest::periodLabels()));
        $this->assertSame(ConfigPage::TAB_DIGEST, ConfigPage::tab('digest'));
    }

    public function testPreviewShowsActiveEntitiesAndWritesNothing(): void
    {
        $this->service('vuln');
        $this->scan('vuln', ['CVE-2026-0001' => 'critical']);
        $this->service('autre', 'b');
        $this->scan('autre', ['CVE-2026-0005' => 'high'], 'b');
        $rows = countElementsInTable(Digest::getTable());

        \Session::changeActiveEntities($this->entities['a'], false);
        $view = Digest::settingsView(true);
        $this->assertTrue($view['can_notify']);
        $this->assertCount(1, $view['digests']);
        $this->assertSame(1, $view['digests'][0]['sections']['vulnerabilities']['count']);
        $this->assertStringContainsString('CVE-2026-0001', (string) json_encode($view['digests']));
        $this->assertStringNotContainsString('CVE-2026-0005', (string) json_encode($view['digests']));
        $this->assertSame($rows, countElementsInTable(Digest::getTable()));
        $this->assertNull(Digest::settingsView(false)['digests']);

        // Sans le droit de lecture des services : pas d'aperçu.
        $right = $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] ?? 0;
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        try {
            $this->assertSame([], Digest::preview());
        } finally {
            $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = $right;
        }
    }

    public function testLongSectionsAreCut(): void
    {
        $facts = [];
        for ($i = 1; $i <= DigestRules::MAX_LINES + 3; $i++) {
            $facts[] = [
                'section' => DigestRules::SECTION_VERSIONS, 'key' => 'm:' . $i, 'services_id' => 0,
                'service' => 'c' . $i, 'stack' => '', 'image' => 'x', 'data' => ['from' => '1', 'to' => '2'],
            ];
        }
        $lines = DigestRules::lines($facts, []);
        $section = Digest::present($lines)[DigestRules::SECTION_VERSIONS];
        $this->assertSame([DigestRules::MAX_LINES + 3, 3], [$section['count'], $section['more']]);
        $this->assertCount(DigestRules::MAX_LINES, $section['rows']);

        $digest = new Digest();
        $digest->fields = ['id' => 0, 'entities_id' => $this->entities['a']];
        $target = new NotificationTargetDigest($this->entities['a'], Digest::EVENT_DIGEST, $digest);
        $target->addDataForTemplate(Digest::EVENT_DIGEST, ['sections' => $lines, 'since' => '2026-03-01 08:00:00']);
        $this->assertStringContainsString('3', $target->data['##digest.versions.more##']);
        $this->assertStringContainsString('2026', $target->data['##digest.since##']);
        $this->assertSame('', $target->data['##digest.eol##']);
    }

    public function testNotificationIsInstalledOnce(): void
    {
        $where = ['itemtype' => Digest::class, 'event' => Digest::EVENT_DIGEST];
        DigestNotification::uninstall();
        $this->assertSame(0, countElementsInTable(Notification::getTable(), $where));
        $this->assertFalse(Digest::canNotify());
        DigestNotification::install();
        DigestNotification::install();
        $this->assertSame(1, countElementsInTable(Notification::getTable(), $where));
        $notification = new Notification();
        $this->assertTrue($notification->getFromDBByCrit($where));
        $this->assertSame(
            count(NotificationSeeder::administrators()),
            countElementsInTable('glpi_notificationtargets', ['notifications_id' => $notification->getID()])
        );
        $content = DigestNotification::content();
        $this->assertStringNotContainsString('{{', $content['content_html']);
        foreach (DigestRules::SECTIONS as $section) {
            $loop = '##FOREACH' . DigestNotification::LOOP . $section . '##';
            $this->assertStringContainsString($loop, $content['content_html']);
            $this->assertStringContainsString($loop, $content['content_text']);
        }
    }
}

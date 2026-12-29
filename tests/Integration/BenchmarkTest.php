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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

use Computer;
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Benchmark;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Service;
use PHPUnit\Framework\TestCase;

/**
 * Bancs de conformité (#75) : import rattaché à un nœud ou à un cluster, historique et évolution,
 * droits, entités, onglet de l'ordinateur, preuve A.8.9 et échappement. Données fictives,
 * connexions inactives.
 */
final class BenchmarkTest extends TestCase
{
    private const XSS = '<script>alert("banc")</script>';

    /** @var array<string, mixed> */
    private array $profile = [];

    private string $suffix = '';

    private int $entity = 0;

    private int $connection = 0;

    private int $cluster = 0;

    private int $computer = 0;

    private int $node = 0;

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
        global $DB;

        $this->suffix = bin2hex(random_bytes(4));
        $this->trackSession();
        // Profil rechargé ici s'il a changé en base : sinon, la page le ferait et effacerait les droits du test.
        \Session::checkValidSessionId();
        $this->profile = $_SESSION['glpiactiveprofile'];
        $this->entity = (int) (new \Entity())->add(['name' => 'PHPUnit banc ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->connection = (int) (new Connection())->add([
            'name'        => 'portainer-banc-' . $this->suffix,
            'entities_id' => 0,
            'is_active'   => 0,
            'url'         => 'https://portainer-banc.exemple.test:9443',
            'api_key'     => 'ptr_fictive_cle_banc',
        ]);
        $this->cluster = (int) (new Connection())->add([
            'name'        => 'kubernetes-banc-' . $this->suffix,
            'type'        => Connection::TYPE_KUBERNETES,
            'entities_id' => $this->entity,
            'is_active'   => 0,
            'url'         => 'https://kubernetes-banc.exemple.test:6443',
            'api_key'     => 'jeton_fictif_banc',
        ]);
        $this->computer = (int) (new Computer())->add(['name' => 'hote-banc-' . $this->suffix, 'entities_id' => 0]);
        $DB->insert(Node::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->connection,
            'node_uid'                              => 'hote-' . $this->suffix,
            'hostname'                              => 'hote-banc-' . $this->suffix,
            'role'                                  => 'worker',
            'state'                                 => 'ready',
            'computers_id'                          => $this->computer,
        ]);
        $this->node = (int) $DB->insertId();
    }

    protected function tearDown(): void
    {
        global $DB;

        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        $DB->delete(Benchmark::getTable(), ['plugin_dockerinventory_connections_id' => [
            $this->connection, $this->cluster,
        ]]);
        $DB->delete(Node::getTable(), ['plugin_dockerinventory_connections_id' => $this->connection]);
        (new Computer())->delete(['id' => $this->computer], true);
        (new Connection())->delete(['id' => $this->connection], true);
        (new Connection())->delete(['id' => $this->cluster], true);
        (new \Entity())->delete(['id' => $this->entity], true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    private static function fixture(string $name): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/scans/' . $name);
    }

    /** @return list<array<string, mixed>> */
    private function series(): array
    {
        return Benchmark::series(['plugin_dockerinventory_connections_id' => [$this->connection, $this->cluster]]);
    }

    private function page(): string
    {
        $_GET = $_REQUEST = ['view' => 'benchmarks'];
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/front/version.php');
        } finally {
            $output = (string) ob_get_clean();
            $_GET = $_REQUEST = [];
        }

        return $output;
    }

    public function testImportsAreKeptAndCompared(): void
    {
        $first = Benchmark::import(self::fixture('docker-bench.json'), '../../banc.json', 'node:' . $this->node);
        $this->assertTrue($first['ok'], $first['message']);
        $data = json_decode(self::fixture('docker-bench.json'), true);
        $data['tests'][0]['results'][0]['result'] = 'WARN';
        $data['tests'][0]['results'][1]['result'] = 'PASS';
        $second = Benchmark::import((string) json_encode($data), 'banc2.json', 'node:' . $this->node);
        $this->assertTrue($second['ok'], $second['message']);

        $series = $this->series();
        $this->assertCount(1, $series);
        $this->assertSame($second['id'], $series[0]['id']);
        $this->assertSame(['1.1'], $series[0]['previous']['new_failures']);
        $this->assertSame(['1.2'], $series[0]['previous']['fixed']);
        $this->assertSame(0, $series[0]['previous']['delta']);
        $this->assertCount(2, $series[0]['history']);
        $this->assertSame('banc.json', $series[0]['history'][1]['filename']);
        $this->assertSame(1, $series[0]['sections'][0]['failed']);

        $html = $this->page();
        $this->assertStringContainsString('hote-banc-' . $this->suffix, $html);
        $this->assertStringContainsString('data-dockerinventory-benchmark="' . $second['id'] . '"', $html);
        $this->assertStringContainsString('import_benchmark', $html);

        $computer = new Computer();
        $this->assertTrue($computer->getFromDB($this->computer));
        ob_start();
        Node::displayTabContentForItem($computer);
        $tab = (string) ob_get_clean();
        $this->assertStringContainsString('Docker Bench for Security', $tab);

        $evidence = Evidence::benchmarks();
        $this->assertNotNull($evidence);
        $this->assertContains('hote-banc-' . $this->suffix, array_column($evidence['reports'], 'target'));

        $this->assertTrue(Benchmark::remove($first['id']));
        $this->assertNull($this->series()[0]['previous']);
    }

    public function testTargetMustMatchTheToolAndUnknownFormatStoresNothing(): void
    {
        $table = Benchmark::getTable();
        $before = countElementsInTable($table);
        foreach (
            [
                ['kube-bench.json', 'cluster:' . $this->cluster],
                ['kubescape.json', 'node:' . $this->node],
                ['docker-bench.json', 'node:999999999'],
                ['trivy.json', 'node:' . $this->node],
            ] as [$file, $target]
        ) {
            $this->assertFalse(Benchmark::import(self::fixture($file), $file, $target)['ok'], $file . ' ' . $target);
        }
        $this->assertSame($before, countElementsInTable($table));

        $result = Benchmark::import(self::fixture('kubescape.json'), 'k.json', 'cluster:' . $this->cluster);
        $this->assertTrue($result['ok'], $result['message']);
        $report = new Benchmark();
        $this->assertTrue($report->getFromDB($result['id']));
        $this->assertSame($this->entity, (int) $report->fields['entities_id']);
    }

    public function testRightsAndEntities(): void
    {
        $result = Benchmark::import(self::fixture('kube-bench.json'), 'kb.json', 'node:' . $this->node);
        $this->assertTrue($result['ok'], $result['message']);

        $_SESSION['glpiactiveprofile'][ImageScan::RIGHTNAME] = 0;
        $this->assertFalse(Benchmark::import(self::fixture('kube-bench.json'), 'kb.json', 'node:' . $this->node)['ok']);
        $this->assertFalse(Benchmark::remove($result['id']));
        $html = $this->page();
        $this->assertStringNotContainsString('import_benchmark', $html);
        $this->assertStringNotContainsString('purge_benchmark', $html);

        $_SESSION['glpiactiveprofile'] = $this->profile;
        // Entité sans le nœud de l'entité racine : ni cible, ni rapport, ni suppression.
        \Session::changeActiveEntities($this->entity, false);
        $this->assertArrayNotHasKey('node:' . $this->node, Benchmark::targets()[Benchmark::TARGET_NODE]);
        $this->assertSame([], $this->series());
        $this->assertFalse(Benchmark::remove($result['id']));

        \Session::changeActiveEntities(0, true);
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->assertNull(Evidence::benchmarks());
    }

    public function testReportTextsAreEscaped(): void
    {
        $result = Benchmark::import((string) json_encode([
            'dockerbenchsecurity' => self::XSS,
            'tests' => [['id' => self::XSS, 'desc' => self::XSS, 'results' => [
                ['id' => self::XSS, 'desc' => self::XSS, 'result' => 'WARN'],
            ]]],
        ]), self::XSS . '.json', 'node:' . $this->node);
        $this->assertTrue($result['ok'], $result['message']);

        $html = $this->page();
        $this->assertStringNotContainsString('<script>alert', $html);
        $this->assertStringContainsString('&lt;script&gt;', $html);
    }
}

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

use Glpi\Exception\RedirectException;
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\NucleiFinding;
use GlpiPlugin\Dockerinventory\NucleiScan;
use GlpiPlugin\Dockerinventory\Service;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * Constats Nuclei (#74) dans une vraie instance : import, rattachement aux services, disparition
 * prouvée ou non, droits, entités, ajout à GRC Manager, écran et échappement. Données fictives ;
 * assertions sur des codes et des marqueurs, jamais sur des libellés traduits.
 */
final class NucleiTest extends TestCase
{
    private const XSS = '<script>alert("nuclei")</script>';

    /** Connexion fictive, sans ligne dans la table des connexions. */
    private const CONNECTION = 999074;

    /** @var array<string, mixed> */
    private array $profile = [];

    private int $entity = 0;

    private int $other = 0;

    /** @var array<string, int> */
    private array $services = [];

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

        $this->trackSession();
        \Session::checkValidSessionId();
        $this->profile = $_SESSION['glpiactiveprofile'];
        \Session::changeActiveEntities(0, true);
        $suffix = bin2hex(random_bytes(4));
        $this->entity = (int) (new \Entity())->add(['name' => 'PHPUnit nuclei ' . $suffix, 'entities_id' => 0]);
        $this->other = (int) (new \Entity())->add(['name' => 'PHPUnit nuclei autre ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities($this->entity, false);
        $route = static fn (string $host): string => ExposureMapper::encode([[
            'source' => ExposureMapper::SOURCE_TRAEFIK, 'host' => $host, 'path' => '', 'tls' => true, 'port' => 8080,
            'protocol' => 'tcp', 'name' => 'web', 'entrypoints' => 'websecure',
        ]]);
        foreach (
            [
                'boutique' => ['routes' => $route('boutique.example.com')],
                'admin'    => ['routes' => $route('admin.example.com')],
                'mesures'  => ['ports' => '9100:9100/tcp, 127.0.0.1:443:443/tcp'],
                'local'    => ['ports' => '9100:9100/tcp (host)'],
            ] as $name => $values
        ) {
            $this->services[$name] = (int) (new Service())->add($values + [
                'name' => 'nuclei-' . $name, 'service_uid' => $name . '-' . $suffix, 'entities_id' => $this->entity,
                'kind' => 'swarm', 'image' => 'nginx', 'plugin_dockerinventory_connections_id' => self::CONNECTION,
            ]);
            $this->assertGreaterThan(0, $this->services[$name]);
        }
        $DB->insert(Node::getTable(), [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'node_uid'                              => 'srv1-' . $suffix,
            'hostname'                              => 'srv1.example.com',
            'address'                               => '192.0.2.99',
        ]);
    }

    protected function tearDown(): void
    {
        global $DB;

        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        $_GET = $_POST = $_REQUEST = $_FILES = [];
        foreach ([NucleiFinding::getTable(), NucleiScan::getTable()] as $table) {
            $DB->delete($table, ['entities_id' => [$this->entity, $this->other]]);
        }
        $DB->delete(Node::getTable(), ['plugin_dockerinventory_connections_id' => self::CONNECTION]);
        foreach ($this->services as $id) {
            (new Service())->delete(['id' => $id], true);
        }
        (new \Entity())->delete(['id' => $this->entity], true);
        (new \Entity())->delete(['id' => $this->other], true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    private static function fixture(): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/scans/nuclei.jsonl');
    }

    /**
     * Ligne d'un fichier de résultats sur https://<hôte>.
     *
     * @param array<string, mixed> $values
     */
    private static function line(string $host, string $template, string $date, array $values = []): string
    {
        return json_encode($values + [
            'template-id'    => $template,
            'info'           => ['name' => $template, 'severity' => 'high'],
            'type'           => 'http',
            'host'           => $host,
            'port'           => '443',
            'scheme'         => 'https',
            'url'            => 'https://' . $host,
            'timestamp'      => $date . 'T10:00:00Z',
            'matcher-status' => true,
        ], JSON_UNESCAPED_SLASHES) . "\n";
    }

    /** @param array<string, mixed> $values */
    private static function miss(string $host, string $template, string $date, array $values = []): string
    {
        return self::line($host, $template, $date, $values + ['matcher-status' => false]);
    }

    private function import(string $content, string $scope = '', bool $same = false, string $date = ''): int
    {
        $result = NucleiScan::import($content, '../../resultats.jsonl', $scope, $same, $date);
        $this->assertTrue($result['ok'], $result['message']);

        return $result['id'];
    }

    /** @return array<string, mixed> Ligne enregistrée du constat d'un modèle. */
    private function stored(string $template): array
    {
        $finding = new NucleiFinding();
        $this->assertTrue($finding->getFromDBByCrit(['entities_id' => $this->entity, 'template_id' => $template]));

        return $finding->fields;
    }

    /** @return array<string, array<string, mixed>> Constats affichés, par modèle. */
    private function shown(string $filter = ''): array
    {
        $findings = [];
        foreach (NucleiFinding::overview($filter)['groups'] as $group) {
            foreach ($group['findings'] as $finding) {
                $findings[$finding['template_id']] = $finding;
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function open(string $page, array $get = [], array $post = []): string
    {
        $_GET = $get;
        $_POST = $post;
        $_REQUEST = $get + $post;
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/front/' . $page);
        } finally {
            $output = (string) ob_get_clean();
            $_GET = $_POST = $_REQUEST = [];
        }

        return $output;
    }

    private function tab(string $service): string
    {
        $item = new Service();
        $this->assertTrue($item->getFromDB($this->services[$service]));
        ob_start();
        Exposure::displayTabContentForItem($item);

        return (string) ob_get_clean();
    }

    public function testFixtureIsImportedAndLinkedToServices(): void
    {
        global $DB;

        $id = $this->import(self::fixture());
        $scan = new NucleiScan();
        $this->assertTrue($scan->getFromDB($id));
        $this->assertSame('resultats.jsonl', $scan->fields['name']);
        foreach (['findings' => 5, 'created' => 5, 'resolved' => 0, 'tested' => 1, 'unreachable' => 1] as $k => $n) {
            $this->assertSame($n, (int) $scan->fields[$k], $k);
        }

        $shown = $this->shown();
        $this->assertCount(5, $shown);
        $this->assertSame('CVE-2099-0001', array_key_first($this->shown(NucleiFinding::FILTER_SERIOUS)));
        $this->assertSame([$this->services['boutique'] => 'route'], $shown['CVE-2099-0001']['services']);
        $this->assertSame([$this->services['admin'] => 'route'], $shown['exemple-panel']['services']);
        // Port publié sur tous les nœuds ; le port en mode « host » d'un service absent du nœud, non.
        $this->assertSame([$this->services['mesures'] => 'port'], $shown['exemple-metrics']['services']);
        // Hôte inconnu : affiché à part, jamais perdu.
        $this->assertSame(['exemple-tls'], array_keys($this->shown(NucleiFinding::FILTER_UNLINKED)));

        // Rien de ce qui peut porter un secret n'est enregistré.
        $rows = iterator_to_array($DB->request([
            'FROM' => NucleiFinding::getTable(), 'WHERE' => ['entities_id' => $this->entity],
        ]), false);
        $this->assertStringNotContainsString('fictif-', (string) json_encode($rows));
        $this->assertStringNotContainsString('valeur-fictive', (string) json_encode($rows));

        $html = $this->open('version.php', ['view' => 'nuclei']);
        $this->assertStringContainsString('data-dockerinventory-nuclei-group="unlinked"', $html);
        $this->assertStringContainsString('data-dockerinventory-nuclei-scan="' . $id . '"', $html);
        $this->assertStringContainsString('https://boutique.example.com:443/panier', $html);
        $this->assertStringContainsString('import_nuclei', $html);
        $exposure = $this->open('version.php', ['view' => 'exposure']);
        $this->assertStringContainsString('ti-radar-2', $exposure);
        $this->assertStringContainsString('view=nuclei', $exposure);

        $marker = 'data-dockerinventory-nuclei="' . $shown['CVE-2099-0001']['id'] . '"';
        $this->assertStringContainsString($marker, $this->tab('boutique'));
        $this->assertStringNotContainsString($marker, $this->tab('admin'));

        $evidence = Evidence::nucleiFindings(1);
        $this->assertNotNull($evidence);
        $this->assertSame([5, 1, 0, 1], [
            $evidence['open_total'], $evidence['unlinked_total'], $evidence['unverified_total'], $evidence['scans'],
        ]);
        $this->assertSame('CVE-2099-0001', $evidence['findings'][0]['template']);
        $this->assertCount(1, $evidence['findings']);

        // Même fichier déposé deux fois : aucun doublon.
        $this->import(self::fixture());
        $this->assertSame(5, countElementsInTable(NucleiFinding::getTable(), ['entities_id' => $this->entity]));
    }

    public function testNoServiceIsShownAsHealthyWithoutProof(): void
    {
        // Ni fichier, ni constat : la carte le dit sans pastille verte.
        $card = static fn (string $html): string => substr($html, (int) strpos($html, 'ti-radar-2'));
        $this->assertStringNotContainsString('success', $card($this->tab('local')));
        $this->import(self::fixture());
        $this->assertStringContainsString('ti-help-circle', $card($this->tab('local')));
        $this->assertStringNotContainsString('success', $card($this->tab('local')));
    }

    public function testMissingFindingStaysOpenWithoutProof(): void
    {
        $this->import(self::line('boutique.example.com', 'a', '2026-02-01'));
        $this->import(self::line('admin.example.com', 'b', '2026-02-02'));

        $this->assertNull($this->stored('a')['date_resolved']);
        $this->assertTrue($this->shown()['a']['unverified']);
        $this->assertFalse($this->shown()['b']['unverified']);
        $this->assertSame(['a'], array_keys($this->shown(NucleiFinding::FILTER_UNVERIFIED)));
    }

    public function testTemplateRunAgainWithoutResultClosesTheFinding(): void
    {
        $first = self::line('boutique.example.com', 'a', '2026-02-03')
            . self::line('boutique.example.com', 'b', '2026-02-03')
            . self::line('admin.example.com', 'c', '2026-02-03');
        $this->import($first);

        // Plus ancien, autre cible ou modèle en erreur : rien n'est clos.
        $this->import(self::miss('boutique.example.com', 'a', '2026-02-01'));
        $this->import(
            self::miss('admin.example.com', 'a', '2026-02-04')
            . self::miss('boutique.example.com', 'a', '2026-02-04', ['error' => 'timeout'])
        );
        $this->assertNull($this->stored('a')['date_resolved']);

        $proof = $this->import(self::miss('boutique.example.com', 'a', '2026-02-05'));
        $closed = $this->stored('a');
        $this->assertSame(NucleiScan::PROOF_TESTED, $closed['proof']);
        $this->assertStringStartsWith('2026-02-05', (string) $closed['date_resolved']);
        $this->assertNull($this->stored('b')['date_resolved']);
        $this->assertSame(['a'], array_keys($this->shown(NucleiFinding::FILTER_RESOLVED)));
        $this->assertStringContainsString('ti-circle-check', $this->tab('boutique'));

        // Ancien fichier importé après coup : reste clos ; constaté de nouveau plus tard : rouvert.
        $this->import(self::line('boutique.example.com', 'a', '2026-02-02'));
        $this->assertNotNull($this->stored('a')['date_resolved']);
        $this->assertStringStartsWith('2026-02-02', (string) $this->stored('a')['date_first']);
        $this->import(self::line('boutique.example.com', 'a', '2026-02-06'));
        $this->assertNull($this->stored('a')['date_resolved']);
        $this->assertSame('', $this->stored('a')['proof']);

        // Preuve supprimée : un constat clos par elle serait rouvert ; ici, elle ne porte plus rien.
        $this->assertTrue(NucleiScan::remove($proof));
        $this->assertNull($this->stored('a')['date_resolved']);
    }

    public function testDeclaredScopeClosesOnlyWhatItCovers(): void
    {
        $this->import(
            self::line('boutique.example.com', 'a', '2026-02-01')
            . self::line('admin.example.com', 'b', '2026-02-01')
            . self::line('injoignable.example.com', 'c', '2026-02-01')
        );
        $before = countElementsInTable(NucleiScan::getTable());
        // Déclaration incomplète, cible illisible, fichier vide sans date ou avec une date future.
        foreach (
            [
                ['', 'boutique.example.com', false, '2026-02-02'],
                ['', '', true, '2026-02-02'],
                ['', "https://boutique.example.com\n<x>", true, '2026-02-02'],
                ['', 'https://boutique.example.com', true, ''],
                ['', 'https://boutique.example.com', true, '2999-01-01'],
                ['', '', false, '2026-02-02'],
                ['{"matches": []}', '', false, ''],
            ] as [$content, $scope, $same, $date]
        ) {
            $this->assertFalse(NucleiScan::import($content, 'x', $scope, $same, $date)['ok'], $scope . $date);
        }
        $this->assertSame($before, countElementsInTable(NucleiScan::getTable()));

        $id = $this->import(
            self::miss('injoignable.example.com', 'z', '2026-02-02', ['error' => 'skipped']),
            "https://boutique.example.com\nhttps://injoignable.example.com",
            true
        );
        $this->assertSame(NucleiScan::PROOF_DECLARED, $this->stored('a')['proof']);
        $this->assertNull($this->stored('b')['date_resolved']);
        $this->assertNull($this->stored('c')['date_resolved']);
        $this->assertStringContainsString(
            'https://boutique.example.com:443',
            $this->open('version.php', ['view' => 'nuclei', 'filter' => 'resolved'])
        );

        // Fichier vide d'un scan sans constat : accepté avec les cibles et la date.
        $this->import('', 'admin.example.com', true, '2026-02-03');
        $this->assertStringStartsWith('2026-02-03', (string) $this->stored('b')['date_resolved']);

        // Import supprimé : le constat qu'il avait clos est rouvert.
        $this->assertTrue(NucleiScan::remove($id));
        $this->assertNull($this->stored('a')['date_resolved']);
        $this->assertNotNull($this->stored('b')['date_resolved']);
    }

    public function testRemovingAnImportRemovesOnlyItsOwnFindings(): void
    {
        $first = $this->import(
            self::line('boutique.example.com', 'a', '2026-02-01')
            . self::line('boutique.example.com', 'b', '2026-02-01')
        );
        $this->import(self::line('boutique.example.com', 'b', '2026-02-02'));
        $this->assertTrue(NucleiScan::remove($first));
        $this->assertSame(['b'], array_keys($this->shown()));
    }

    public function testRightsAndEntities(): void
    {
        $id = $this->import(self::line('boutique.example.com', 'a', '2026-02-01'));
        $finding = (int) $this->stored('a')['id'];
        $add = static fn (array $input): int => 1;
        $this->assertFalse(NucleiScan::remove(0));
        $this->assertFalse(NucleiFinding::sendToGrc(0, $add)['ok']);

        // Lecture seule : constats visibles, sans formulaire ni action.
        $_SESSION['glpiactiveprofile'][ImageScan::RIGHTNAME] = 0;
        $this->assertFalse(NucleiScan::import(self::fixture(), 'x')['ok']);
        $this->assertFalse(NucleiScan::remove($id));
        $this->assertFalse(NucleiFinding::sendToGrc($finding, $add)['ok']);
        $html = $this->open('version.php', ['view' => 'nuclei']);
        $this->assertStringContainsString('data-dockerinventory-nuclei="' . $finding . '"', $html);
        foreach (['import_nuclei', 'purge_nuclei', 'send_grc'] as $action) {
            $this->assertStringNotContainsString($action, $html);
        }

        // Autre entité : ni constat, ni import, ni action.
        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities($this->other, false);
        $this->assertSame([], $this->shown());
        $this->assertSame([], NucleiScan::visible());
        $this->assertFalse(NucleiScan::remove($id));
        $this->assertFalse(NucleiFinding::sendToGrc($finding, $add)['ok']);
        foreach ([['purge_nuclei' => 1, 'id' => $id], ['send_grc' => 1, 'id' => $finding]] as $post) {
            try {
                $this->open('nuclei.form.php', [], $post);
                $this->fail('action acceptée');
            } catch (HttpExceptionInterface $e) {
                $this->assertContains($e->getStatusCode(), [403, 404]);
            }
        }
        // Un import dans cette entité ne touche pas les constats de l'autre.
        $this->import(self::miss('boutique.example.com', 'a', '2026-02-05'));
        \Session::changeActiveEntities($this->entity, false);
        $this->assertNull($this->stored('a')['date_resolved']);

        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->assertNull(Evidence::nucleiFindings());
    }

    public function testFindingIsAddedToGrcOnceOnClick(): void
    {
        $this->import(self::fixture());
        $id = (int) $this->stored('CVE-2099-0001')['id'];
        /** @var \ArrayObject<int, array<string, string>> $received */
        $received = new \ArrayObject();
        $add = static function (array $input) use ($received): int {
            $received->append($input);

            return 42;
        };
        $this->assertFalse(NucleiFinding::sendToGrc($id, static fn (array $input): int => 0)['ok']);
        $this->assertCount(0, $received);
        $this->assertTrue(NucleiFinding::sendToGrc($id, $add)['ok']);
        $this->assertFalse(NucleiFinding::sendToGrc($id, $add)['ok']);
        $this->assertCount(1, $received);
        $sent = $received[0] ?? [];
        $this->assertSame(
            ['boutique.example.com', '443', 'critical', '2026-05-04', 'CVE-2099-0001'],
            [
                $sent['host'] ?? '', $sent['port'] ?? '', $sent['level'] ?? '', $sent['date'] ?? '',
                $sent['cves'] ?? '',
            ]
        );
        $this->assertSame(42, (int) $this->stored('CVE-2099-0001')['grc_finding']);
        $this->assertTrue($this->shown()['CVE-2099-0001']['in_grc']);
        // Une simple information n'est pas un constat pour GRC.
        $this->assertFalse(NucleiFinding::sendToGrc((int) $this->stored('exemple-panel')['id'], $add)['ok']);
        // GRC enregistre dans l'entité active : elle doit être celle du constat.
        $metrics = (int) $this->stored('exemple-metrics')['id'];
        \Session::changeActiveEntities(0, true);
        $this->assertFalse(NucleiFinding::sendToGrc($metrics, $add)['ok']);
        $this->assertCount(1, $received);
    }

    public function testActionsRedirectToTheScreen(): void
    {
        $id = $this->import(self::line('boutique.example.com', 'a', '2026-02-01'));
        foreach ([[], ['import_nuclei' => 1], ['purge_nuclei' => 1, 'id' => $id]] as $post) {
            try {
                $this->open('nuclei.form.php', [], $post);
                $this->fail('pas de redirection');
            } catch (RedirectException $e) {
                $this->assertSame(NucleiFinding::getPageURL(), $e->getResponse()->getTargetUrl());
            }
        }
        $this->assertSame([], NucleiScan::visible());
        $this->assertSame([], $this->shown());
    }

    public function testFileTextsAreEscaped(): void
    {
        $this->import(self::line('boutique.example.com', self::XSS, '2026-02-01', [
            'info'         => [
                'name' => self::XSS, 'severity' => 'critical', 'description' => self::XSS, 'remediation' => self::XSS,
            ],
            'matcher-name' => self::XSS,
            'matched-at'   => 'https://boutique.example.com/' . self::XSS,
            'template-url' => 'javascript:alert(1)',
        ]));
        foreach ([$this->open('version.php', ['view' => 'nuclei']), $this->tab('boutique')] as $html) {
            $this->assertStringNotContainsString('<script>alert', $html);
            $this->assertStringNotContainsString('javascript:alert', $html);
            $this->assertStringContainsString('&lt;script&gt;', $html);
        }
    }
}

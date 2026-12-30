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

use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Falco\FalcoException;
use GlpiPlugin\Dockerinventory\Falco\FalcoImporter;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Score\HealthScore;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceScore;
use GlpiPlugin\Dockerinventory\Tests\FalcoFixture;
use PHPUnit\Framework\TestCase;

/**
 * Alertes d'exécution (#202), de la lecture d'un faux Falcosidekick-UI aux écrans : comptage sans doublon,
 * conservation, rattachement, droits, entités, échappement, ticket proposé, score et combinaisons.
 */
final class RuntimeAlertTest extends TestCase
{
    use PageTrait;

    private const SHELL = 'Terminal shell in container';

    private int $entity = 0;

    private int $child = 0;

    private int $falco = 0;

    private int $portainer = 0;

    private int $web = 0;

    private int $api = 0;

    private int $now = 0;

    private int $status = 0;

    private string $time = '';

    /** @var list<array<string, mixed>> */
    private array $events = [];

    /** @var list<array{string, array<string, scalar>, array<string, string>}> */
    private array $calls = [];

    /** @var list<int> */
    private array $tickets = [];

    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(4));
        $this->trackSession();
        $this->time = (string) $_SESSION['glpi_currenttime'];
        $this->now = (int) strtotime($this->time);
        $this->events = FalcoFixture::dated(FalcoFixture::load()['events'], $this->now);
        $this->entity = (int) (new \Entity())->add(['name' => 'PHPUnit Falco ' . $suffix, 'entities_id' => 0]);
        $this->child = (int) (new \Entity())->add(['name' => 'Fille ' . $suffix, 'entities_id' => $this->entity]);
        \Session::changeActiveEntities($this->entity, true);
        $this->portainer = (int) (new Connection())->add([
            'name'        => 'portainer-falco-' . $suffix,
            'entities_id' => $this->entity,
            'is_active'   => 0,
            'url'         => 'https://portainer-falco.exemple.test:9443',
            'api_key'     => 'cle-' . 'fictive',
        ]);
        $this->falco = (int) (new Connection())->add([
            'type'        => Connection::TYPE_FALCO,
            'name'        => 'falco-' . $suffix,
            'entities_id' => $this->entity,
            'is_active'   => 1,
            'url'         => 'https://falco.exemple.test:2802',
        ]);
        $this->web = $this->service('web-' . $suffix, [
            'image'           => 'registre.exemple.test/boutique/web',
            'container_uids'  => '3ad7b26ded6d' . str_repeat('0', 52),
            'container_names' => 'boutique-web-1',
            'ports'           => '443:443/tcp',
        ]);
        $this->api = $this->service('api-' . $suffix, [
            'entities_id'     => $this->child,
            'stack_name'      => 'boutique',
            'service_uid'     => 'k8s/deployment/boutique/api/api',
            'image'           => 'registre.exemple.test/boutique/api',
            'container_names' => 'api',
        ]);
    }

    protected function tearDown(): void
    {
        global $DB;

        $_SESSION['glpi_currenttime'] = $this->time;
        $_SESSION['glpiactiveprofile'] = $this->initialProfile;
        ScoreSettings::restoreDefaults();
        \Session::changeActiveEntities(0, true);
        foreach ($this->tickets as $ticket) {
            (new \Ticket())->delete(['id' => $ticket], true);
        }
        $DB->delete(Service::getTable(), ['id' => [$this->web, $this->api]]);
        foreach ([$this->falco, $this->portainer] as $connection) {
            (new Connection())->delete(['id' => $connection], true);
        }
        $this->assertSame(0, countElementsInTable(RuntimeAlert::getTable(), [
            'plugin_dockerinventory_connections_id' => $this->falco,
        ]));
        (new \Entity())->delete(['id' => $this->child], true);
        (new \Entity())->delete(['id' => $this->entity], true);
        RuntimeAlert::resetCache();
        $this->untrackSession();
    }

    /**
     * @param array<string, mixed> $values
     */
    private function service(string $name, array $values): int
    {
        return (int) (new Service())->add($values + [
            'name'                                  => $name,
            'service_uid'                           => $name,
            'entities_id'                           => $this->entity,
            'plugin_dockerinventory_connections_id' => $this->portainer,
        ]);
    }

    private function connection(): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->falco));

        return $connection;
    }

    /**
     * @return array<string, mixed>
     */
    private function import(int $maxAlerts = FalcoImporter::MAX_ALERTS): array
    {
        return (new FalcoImporter(fn (): \GlpiPlugin\Dockerinventory\Falco\FalcoClient
            => FalcoFixture::client($this->events, $this->now, $this->status, $this->calls), $maxAlerts))
            ->import($this->connection());
    }

    private function later(int $seconds): void
    {
        $this->now += $seconds;
        $_SESSION['glpi_currenttime'] = date('Y-m-d H:i:s', $this->now);
    }

    /**
     * @return array<string, mixed>
     */
    private function alert(string $rule): array
    {
        global $DB;

        $row = $DB->request(['FROM' => RuntimeAlert::getTable(), 'WHERE' => [
            'plugin_dockerinventory_connections_id' => $this->falco,
            'rule'                                  => $rule,
        ]])->current();

        return is_array($row) ? $row : [];
    }

    public function testEachAlertIsCountedOnceAndLinked(): void
    {
        $report = $this->import();
        $this->assertSame(
            [Connection::STATUS_OK, 'v2.3.1', 5, 4, 2, 2],
            [$report['status'], $report['version'], $report['new'], $report['alerts'], $report['services'],
                $report['unlinked']]
        );
        // Première lecture : toute la durée de conservation.
        $this->assertSame((30 * DAY_TIMESTAMP) . 's', $this->calls[1][1]['since']);
        $shell = $this->alert(self::SHELL);
        $this->assertSame(
            [$this->web, 'container', 2, FalcoMapper::CRITICAL, date('Y-m-d H:i:s', $this->now - 900)],
            [(int) $shell['plugin_dockerinventory_services_id'], $shell['link_method'], (int) $shell['occurrences'],
                (int) $shell['priority'], $shell['first_date']]
        );
        // Service d'une entité fille : l'alerte prend son entité.
        $file = $this->alert('Read sensitive file untrusted');
        $this->assertSame(
            [$this->api, 'pod', $this->child],
            [(int) $file['plugin_dockerinventory_services_id'], $file['link_method'], (int) $file['entities_id']]
        );
        // Priorité moins grave que celle de la connexion : pas gardée.
        $this->assertSame([], $this->alert('Contact K8S API Server From Container'));

        // Relue avec un recouvrement, une alerte arrivée en retard et une nouvelle occurrence.
        $this->later(120);
        $this->events[] = ['uuid' => '00000000-0000-4000-8000-0000000000aa',
            'time' => gmdate('Y-m-d\TH:i:s\Z', $this->now - 400)] + $this->events[0];
        $report = $this->import();
        $this->assertSame([1, 4], [$report['new'], $report['alerts']]);
        $this->assertSame('720s', $this->calls[3][1]['since']);
        $shell = $this->alert(self::SHELL);
        $this->assertSame(3, (int) $shell['occurrences']);
        $this->assertSame(date('Y-m-d H:i:s', $this->now - 400), $shell['last_date']);
        $this->assertSame(0, $this->import()['new']);

        // Ni texte de l'alerte ni ligne de commande en base.
        $this->assertStringNotContainsString('mot-de-passe', (string) json_encode([
            $shell, $this->connection()->fields,
        ]));
    }

    public function testFailedReadChangesNothingButRetentionApplies(): void
    {
        $this->import();
        $cursor = $this->connection()->fields['falco_cursor'];
        $this->later(3600);
        $this->status = 401;
        $report = $this->import();
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $connection = $this->connection();
        $this->assertStringContainsString(
            Connection::errorLabels()[FalcoException::UNAUTHORIZED],
            $connection->importMessage($report)
        );
        $this->assertSame($cursor, $connection->fields['falco_cursor']);
        $this->assertSame(2, (int) $this->alert(self::SHELL)['occurrences']);
        // La lecture suivante reprend là où la dernière réussie s'est arrêtée.
        $this->status = 0;
        $this->assertSame(0, $this->import()['new']);
        $this->assertSame('4200s', $this->calls[count($this->calls) - 1][1]['since']);

        $this->status = 503;
        $this->later(31 * DAY_TIMESTAMP);
        $this->assertSame(4, $this->import()['purged']);
        $this->assertSame([], $this->alert(self::SHELL));
    }

    public function testLimitsAreReported(): void
    {
        $report = $this->import(2);
        $this->assertSame(
            [Connection::STATUS_PARTIAL, 2, 2],
            [$report['status'], $report['alerts'], $report['ignored']]
        );
        // Les plus graves sont gardées.
        $this->assertNotSame([], $this->alert(self::SHELL));
        $this->assertSame([], $this->alert('Create files below dev'));

        $template = $this->events[0];
        for ($i = 0; $i < 10001; $i++) {
            $this->events[] = ['uuid' => sprintf('11111111-0000-4000-8000-%012d', $i)] + $template;
        }
        $report = $this->import();
        $this->assertTrue($report['truncated']);
        $this->assertSame(Connection::STATUS_PARTIAL, $report['status']);
        $this->assertStringContainsString('10000', $this->connection()->importMessage($report));
        $this->events = [['priority' => 'inconnue'] + $template];
        $this->assertCount(3, FalcoImporter::notes(['truncated' => true, 'ignored' => 1, 'unreadable' => 2]));
    }

    public function testLinkFollowsServicesAndConnection(): void
    {
        $service = new Service();
        // Retiré : l'alerte garde son service ; supprimé : elle le perd.
        $this->import();
        $this->assertTrue($service->update(['id' => $this->web, 'is_retired' => 1]));
        $this->import();
        $this->assertSame($this->web, (int) $this->alert(self::SHELL)['plugin_dockerinventory_services_id']);
        $this->assertTrue($service->delete(['id' => $this->web], true));
        $this->assertSame(0, (int) $this->alert(self::SHELL)['plugin_dockerinventory_services_id']);
        // Connexion déplacée dans l'entité fille : ses alertes suivent aussitôt.
        $connection = $this->connection();
        $this->assertTrue($connection->update(['id' => $this->falco, 'entities_id' => $this->child]));
        $this->assertSame($this->child, (int) $this->alert(self::SHELL)['entities_id']);
    }

    public function testConnectionSettingsAreBounded(): void
    {
        $connection = $this->connection();
        $this->assertSame([4, 30, -1], [
            (int) $connection->fields['falco_priority'], (int) $connection->fields['falco_retention'],
            (int) $connection->fields['falco_ticket_priority'],
        ]);
        foreach (
            [
                [['falco_priority' => '99', 'falco_retention' => '9999', 'falco_ticket_priority' => '8'], [4, 365, -1]],
                [['falco_priority' => '2', 'falco_retention' => '0', 'falco_ticket_priority' => 'x'], [2, 30, -1]],
                [['falco_priority' => '7', 'falco_retention' => '7', 'falco_ticket_priority' => '0'], [7, 7, 0]],
            ] as [$input, $expected]
        ) {
            $this->assertTrue($connection->update(['id' => $this->falco, 'falco_cursor' => 'x'] + $input));
            $saved = $this->connection()->fields;
            $this->assertSame($expected, [
                (int) $saved['falco_priority'], (int) $saved['falco_retention'], (int) $saved['falco_ticket_priority'],
            ]);
            $this->assertNull($saved['falco_cursor']);
        }
        // Réglages d'une autre source : ignorés.
        $portainer = new Connection();
        $portainer->getFromDB($this->portainer);
        $this->assertTrue($portainer->update(['id' => $this->portainer, 'falco_priority' => 0, 'comment' => 'x']));
        $this->assertSame(4, (int) $portainer->fields['falco_priority']);

        $ok = FalcoImporter::test(FalcoFixture::client($this->events, $this->now, $this->status));
        $this->assertTrue($ok['ok']);
        $this->assertStringContainsString('6', $ok['message']);
        $this->status = 404;
        $refused = FalcoImporter::test(FalcoFixture::client($this->events, $this->now, $this->status));
        $this->assertSame(
            ['ok' => false, 'message' => Connection::errorLabels()[FalcoException::NOT_FOUND]],
            $refused
        );
    }

    public function testNewConnectionFormProposesTheDefaults(): void
    {
        ob_start();
        (new Connection())->showForm(-1, ['type' => Connection::TYPE_FALCO]);
        $html = (string) ob_get_clean();
        $document = new \DOMDocument();
        $this->assertTrue(@$document->loadHTML('<?xml encoding="utf-8"?>' . $html));
        $xpath = new \DOMXPath($document);
        $this->assertSame([(string) FalcoMapper::WARNING, '-1', (string) FalcoImporter::DEFAULT_RETENTION], [
            $xpath->evaluate('string(//select[@name="falco_priority"]/option[@selected]/@value)'),
            $xpath->evaluate('string(//select[@name="falco_ticket_priority"]/option[@selected]/@value)'),
            $xpath->evaluate('string(//input[@name="falco_retention"]/@value)'),
        ]);
    }

    public function testScreensFilterAndEscape(): void
    {
        $this->assertStringContainsString('ti-plug-connected', $this->page('version.php', ['view' => 'runtime']));
        $this->import();
        $html = $this->page('version.php', ['view' => 'runtime']);
        $this->assertSame(4, substr_count($html, 'data-dockerinventory-runtime='));
        $this->assertStringNotContainsString('<img src=x', $html);
        $this->assertStringNotContainsString('<script>alert(202)', $html);
        $this->assertStringNotContainsString('<b>balise', $html);
        $this->assertStringContainsString('&lt;img src=x', $html);
        $this->assertStringNotContainsString('create_ticket', $html);

        $critical = $this->page('version.php', ['view' => 'runtime', 'filter' => '2']);
        $this->assertSame(1, substr_count($critical, 'data-dockerinventory-runtime='));
        $this->assertStringContainsString(self::SHELL, $critical);
        $this->assertCount(2, RuntimeAlert::overview(RuntimeAlert::FILTER_UNLINKED)['alerts']);
        $this->assertCount(4, RuntimeAlert::overview('inconnu')['alerts']);
        $this->assertSame(1, RuntimeAlert::overview('', 99)['page']);
        $this->assertCount(1, RuntimeAlert::overview('', 1, $this->api)['alerts']);
        $ofService = $this->page('version.php', ['view' => 'runtime', 'service' => $this->api]);
        $this->assertSame(1, substr_count($ofService, 'data-dockerinventory-runtime='));

        $service = new Service();
        $service->getFromDB($this->web);
        $this->assertStringContainsString(
            RuntimeAlert::getIcon(),
            (string) (new RuntimeAlert())->getTabNameForItem($service)
        );
        $tab = self::rendered(static fn () => RuntimeAlert::displayTabContentForItem($service));
        $this->assertSame(1, substr_count($tab, 'data-dockerinventory-runtime='));
        $this->assertFalse(RuntimeAlert::displayTabContentForItem(new \Computer()));
        $this->assertSame('', (new RuntimeAlert())->getTabNameForItem(new \Computer()));

        // Dernière lecture en échec : dite sur l'écran.
        $this->status = 500;
        $this->import();
        $this->assertStringContainsString(
            htmlescape(Connection::errorLabels()[FalcoException::SERVER_ERROR]),
            $this->page('version.php', ['view' => 'runtime'])
        );
        // Sans connexion ni alerte, pas d'onglet.
        $this->assertTrue($this->connection()->update(['id' => $this->falco, 'is_active' => 0]));
        RuntimeAlert::resetCache();
        global $DB;
        $DB->delete(RuntimeAlert::getTable(), ['plugin_dockerinventory_connections_id' => $this->falco]);
        $this->assertSame('', (new RuntimeAlert())->getTabNameForItem($service));
    }

    public function testRightsAndEntities(): void
    {
        $this->import();
        $id = (int) $this->alert(self::SHELL)['id'];
        $alert = new RuntimeAlert();
        $this->assertTrue($alert->can($id, READ));
        foreach ([UPDATE, DELETE, PURGE] as $right) {
            $this->assertFalse($alert->can($id, $right));
        }
        $this->assertFalse($alert->can(-1, CREATE));

        \Session::changeActiveEntities($this->child, false);
        $this->assertFalse($alert->can($id, READ));
        $this->assertCount(1, RuntimeAlert::overview()['alerts']);
        $this->assertSame(1, Evidence::runtimeAlerts()['alerts_total'] ?? null);
        $this->assertSame([], RuntimeAlert::recentByService([$this->web]));
        // Service d'une autre entité : le filtre est ignoré, rien de plus n'est montré.
        $html = $this->page('version.php', ['view' => 'runtime', 'service' => $this->web]);
        $this->assertStringNotContainsString(self::SHELL, $html);
        $service = new Service();
        $service->getFromDB($this->web);
        $this->assertFalse(RuntimeAlert::displayTabContentForItem($service));

        \Session::changeActiveEntities($this->entity, true);
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->assertNull(Evidence::runtimeAlerts());
        $this->assertSame('', (new RuntimeAlert())->getTabNameForItem($service));
        $this->assertFalse(RuntimeAlert::displayTabContentForItem($service));
    }

    public function testTicketIsOnlyProposedThenCreatedOnce(): void
    {
        $this->import();
        $id = (int) $this->alert(self::SHELL)['id'];
        // Aucun ticket proposé par défaut, même par un appel direct.
        $this->assertFalse(RuntimeAlert::createTicket($id)['ok']);
        $this->assertTrue($this->connection()->update(['id' => $this->falco, 'falco_ticket_priority' => 2]));
        $this->assertSame(0, countElementsInTable('glpi_tickets', ['entities_id' => $this->entity]));
        $html = $this->page('version.php', ['view' => 'runtime']);
        $this->assertSame(2, substr_count($html, 'name="create_ticket"'));
        $this->assertFalse(RuntimeAlert::createTicket((int) $this->alert('Create files below dev')['id'])['ok']);

        $_SESSION['glpiactiveprofile']['ticket'] = 0;
        $this->assertStringNotContainsString('create_ticket', $this->page('version.php', ['view' => 'runtime']));
        try {
            RuntimeAlert::createTicket($id);
            $this->fail('Ticket créé sans le droit.');
        } catch (\Throwable $e) {
            $this->assertStringContainsString('AccessDenied', $e::class);
        }
        $_SESSION['glpiactiveprofile'] = $this->initialProfile;

        $xss = (int) $this->alert('<img src=x onerror=alert(202)>')['id'];
        foreach ([$id, $xss] as $alert) {
            $result = RuntimeAlert::createTicket($alert);
            $this->assertTrue($result['ok'], $result['message']);
            $created = new RuntimeAlert();
            $created->getFromDB($alert);
            $this->tickets[] = (int) $created->fields['tickets_id'];
        }
        $this->assertFalse(RuntimeAlert::createTicket($id)['ok']);
        $ticket = new \Ticket();
        $this->assertTrue($ticket->getFromDB($this->tickets[0]));
        $this->assertSame(
            [$this->entity, \Ticket::INCIDENT_TYPE],
            [(int) $ticket->fields['entities_id'], (int) $ticket->fields['type']]
        );
        $this->assertStringContainsString(self::SHELL, $ticket->fields['content']);
        $this->assertTrue($ticket->getFromDB($this->tickets[1]));
        $this->assertStringNotContainsString('<script>', html_entity_decode($ticket->fields['name']));
        $this->assertStringNotContainsString('<img src=x', $ticket->fields['content']);

        // Le lien vers le ticket n'apparaît qu'à qui peut le lire ; le compteur continue après le ticket.
        $this->assertSame($this->tickets[0], RuntimeAlert::overview('2')['alerts'][0]['ticket']['id'] ?? null);
        $_SESSION['glpiactiveprofile']['ticket'] = 0;
        $this->assertNull(RuntimeAlert::overview('2')['alerts'][0]['ticket']);
        $this->assertFalse(RuntimeAlert::overview('2')['alerts'][0]['propose_ticket']);
    }

    public function testScoreAndCombinations(): void
    {
        $service = new Service();
        $score = function () use ($service): array {
            $service->getFromDB($this->web);

            return ServiceScore::forServices([$this->web => $service->fields])[$this->web];
        };
        $before = $score();
        $this->import();
        // Poids nul par défaut : la note ne change pas.
        $this->assertSame([$before['grade'], $before['score']], [$score()['grade'], $score()['score']]);
        $settings = ScoreSettings::defaults();
        $settings['weights'][HealthScore::RUNTIME] = 60;
        $settings['min_coverage'] = 1;
        $this->assertTrue(ScoreSettings::save($settings));
        $with = $score();
        $this->assertSame('critical', $with['criteria'][HealthScore::RUNTIME]['level']);
        $this->assertGreaterThan(0, $with['criteria'][HealthScore::RUNTIME]['points']);
        $rows = array_column(ServiceScore::present($with)['criteria'], null, 'code');
        $this->assertSame(RuntimeAlert::priorityInfos()[2]['label'], $rows[HealthScore::RUNTIME]['finding']);
        // Réglages enregistrés avant ce critère : gardés, il est ignoré.
        unset($settings['weights'][HealthScore::RUNTIME]);
        $this->assertSame(0, ScoreSettings::normalize($settings)['weights'][HealthScore::RUNTIME] ?? null);

        $codes = function () use ($service): array {
            $service->getFromDB($this->web);
            RiskCombination::saveScopeSetting('host');

            $combinations = RiskCombination::forServices([$this->web => $service->fields]);

            return array_column($combinations[$this->web] ?? [], 'code');
        };
        $this->assertContains('exposed_runtime_alert', $codes());
        $this->later((RuntimeAlert::RECENT_DAYS + 1) * DAY_TIMESTAMP);
        $this->assertNotContains('exposed_runtime_alert', $codes());
        $this->assertSame(0, Evidence::runtimeAlerts()['alerts_total'] ?? null);
        RiskCombination::uninstallSettings();
    }

    public function testEvidence(): void
    {
        $this->import();
        $evidence = Evidence::runtimeAlerts(1);
        $this->assertNotNull($evidence);
        $this->assertSame([4, 2, 1], [
            $evidence['alerts_total'], $evidence['unlinked_total'], count($evidence['alerts']),
        ]);
        $this->assertSame(1, $evidence['by_priority'][FalcoMapper::CRITICAL]);
        $this->assertCount(1, $evidence['sources']);
        $this->assertNotSame('', $evidence['sources'][0]['last_read']);
    }
}

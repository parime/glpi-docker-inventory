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
use GlpiPlugin\Dockerinventory\Exposure\CombinationRules;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\Importer;
use GlpiPlugin\Dockerinventory\Install\Backup;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use GlpiPlugin\Dockerinventory\Ticket\EnvTickets;
use GlpiPlugin\Dockerinventory\Ticket\UpdateTickets;
use GlpiPlugin\Dockerinventory\Ticket\VulnTicketPolicy;
use PHPUnit\Framework\TestCase;

/**
 * Secrets en clair dans les variables d'environnement (#200), de bout en bout : une valeur
 * reconnaissable est injectée dans un service Swarm, un conteneur autonome et une charge
 * Kubernetes, puis cherchée dans toute la base, les journaux, la session, les pages, les tickets,
 * l'API et une sauvegarde. Ni elle, ni un de ses morceaux, ni une empreinte ne doit s'y trouver.
 */
final class EnvironmentSecretsImportTest extends TestCase
{
    /** Morceaux de la valeur injectée, introuvables par hasard. */
    private const PIECES = ['qzxWvKj7', 'YgqXzPw3', 'jQvzKxH9'];

    private const SCRIPT = '<script>alert("di200")</script>';

    /** Tables du cœur où un import, un ticket ou une erreur laissent une trace. */
    private const CORE_TABLES = [
        'glpi_logs', 'glpi_events', 'glpi_tickets', 'glpi_itilfollowups', 'glpi_items_tickets', 'glpi_appliances',
        'glpi_crontasks', 'glpi_crontasklogs', 'glpi_queuednotifications', 'glpi_queuedwebhooks', 'glpi_configs',
    ];

    private int $entityId = 0;

    private int $portainerId = 0;

    private int $kubernetesId = 0;

    private string $backupDir = '';

    /** @var array<string, int> Taille de chaque journal avant le test. */
    private array $logs = [];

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

    private static function value(): string
    {
        return implode('', self::PIECES);
    }

    protected function setUp(): void
    {
        $this->trackSession();
        $suffix = bin2hex(random_bytes(4));
        foreach (self::logFiles() as $file) {
            $this->logs[$file] = (int) filesize($file);
        }
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit secrets ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $common = [
            'entities_id'          => $this->entityId,
            'is_active'            => 1,
            'check_env_variables'  => 1,
            'ticket_vuln_enabled'  => 1,
            'ticket_vuln_severity' => VulnTicketPolicy::THRESHOLD_HIGH,
        ];
        $this->portainerId = (int) (new Connection())->add($common + [
            'name'    => 'Portainer secrets ' . $suffix,
            'url'     => 'https://portainer.exemple.test:9443',
            'api_key' => 'ptr_fictive_cle_secrets',
        ]);
        $this->kubernetesId = (int) (new Connection())->add($common + [
            'name'    => 'Kubernetes secrets ' . $suffix,
            'type'    => Connection::TYPE_KUBERNETES,
            'url'     => 'https://kubernetes.exemple.test:6443',
            'api_key' => KubernetesFixture::TOKEN,
        ]);
        $this->assertGreaterThan(0, $this->portainerId);
        $this->assertGreaterThan(0, $this->kubernetesId);
    }

    protected function tearDown(): void
    {
        global $DB;

        $sources = ['plugin_dockerinventory_connections_id' => [$this->portainerId, $this->kubernetesId]];
        foreach ($DB->request(['SELECT' => ['id'], 'FROM' => Service::getTable(), 'WHERE' => $sources]) as $row) {
            $where = ['plugin_dockerinventory_services_id' => (int) $row['id']];
            foreach ($DB->request(['FROM' => EnvTickets::TABLE, 'WHERE' => $where]) as $tracked) {
                (new \Ticket())->delete(['id' => (int) $tracked['tickets_id']], true);
            }
            $DB->delete('glpi_plugin_dockerinventory_services_nodes', $where);
            (new Service())->delete(['id' => (int) $row['id']], true);
        }
        $stacks = 'glpi_plugin_dockerinventory_stacks';
        foreach ($DB->request(['SELECT' => ['appliances_id'], 'FROM' => $stacks, 'WHERE' => $sources]) as $row) {
            (new Appliance())->delete(['id' => (int) $row['appliances_id']], true);
        }
        foreach ([$stacks, Node::getTable()] as $table) {
            $DB->delete($table, $sources);
        }
        foreach ([$this->portainerId, $this->kubernetesId] as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        (new \Entity())->delete(['id' => $this->entityId], true);
        $this->untrackSession();
        if ($this->backupDir !== '') {
            array_map(unlink(...), glob($this->backupDir . '/*') ?: []);
            rmdir($this->backupDir);
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $_GET = $_REQUEST = [];
    }

    /**
     * @return list<string>
     */
    private static function logFiles(): array
    {
        return glob(constant('GLPI_LOG_DIR') . '/*.log') ?: [];
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    /**
     * Variables de test : mot de passe, clé dans une adresse, bonnes pratiques, nom piégé.
     *
     * @return list<string>
     */
    private static function dockerEnv(): array
    {
        return [
            'DB_PASSWORD=' . self::value(),
            'DATABASE_URL=postgres://app:' . self::value() . '@base.exemple.test/app',
            'TOKEN_TTL=' . self::value(),
            'ADMIN_PASSWORD_FILE=/run/secrets/admin',
            self::SCRIPT . '_TOKEN=' . self::value(),
            // Entrée malformée, sans « = » : son texte ne doit pas être gardé non plus.
            'PASSWORD:' . self::value(),
        ];
    }

    /**
     * Import Portainer : service Swarm boutique_web et conteneur autonome sauvegarde-nocturne.
     *
     * @param list<string>|null $env
     * @return array<string, mixed>
     */
    private function importPortainer(?array $env = null): array
    {
        $env ??= self::dockerEnv();
        $fixture = PortainerFixture::load();
        foreach ($fixture['docker']['1']['services'] as $i => $service) {
            if ($service['Spec']['Name'] === 'boutique_web') {
                $fixture['docker']['1']['services'][$i]['Spec']['TaskTemplate']['ContainerSpec']['Env'] = $env;
                // Docker garde aussi la spécification précédente du service.
                $fixture['docker']['1']['services'][$i]['PreviousSpec'] = $service['Spec'];
                $fixture['docker']['1']['services'][$i]['PreviousSpec']['TaskTemplate']['ContainerSpec']['Env'] = $env;
            }
        }
        foreach ($fixture['docker']['2']['inspect'] as $id => $detail) {
            $fixture['docker']['2']['inspect'][$id]['Config']['Env']
                = $detail['Name'] === '/sauvegarde-nocturne' ? $env : ['PATH=/usr/bin'];
        }

        return (new Importer(static fn (Connection $c): PortainerClient => new PortainerClient(
            'https://portainer.exemple.test:9443',
            'ptr_fictive_cle_secrets',
            static fn (string $url): string
                => PortainerFixture::respond($fixture, (string) parse_url($url, PHP_URL_PATH))
        )))->import($this->connection($this->portainerId));
    }

    /**
     * @return array<string, mixed>
     */
    private function importKubernetes(): array
    {
        $fixture = KubernetesFixture::load();
        foreach ($fixture['deployments'] as $i => $deployment) {
            if ($deployment['metadata']['name'] === 'vitrine') {
                $path = &$fixture['deployments'][$i];
                $path['spec']['template']['spec']['containers'][0]['env'][]
                    = ['name' => 'SMTP_PASSWORD', 'value' => self::value()];
                // Copie de la spécification gardée par kubectl apply dans une annotation.
                $path['metadata']['annotations']['kubectl.kubernetes.io/last-applied-configuration']
                    = (string) json_encode($deployment['spec']) . self::value();
                unset($path);
            }
        }

        return (new KubernetesImporter(static fn (Connection $c): KubernetesClient => new KubernetesClient(
            'https://kubernetes.exemple.test:6443',
            KubernetesFixture::TOKEN,
            '',
            KubernetesFixture::transport($fixture)
        )))->import($this->connection($this->kubernetesId));
    }

    private function service(int $connectionId, string $name): Service
    {
        $service = new Service();
        $this->assertTrue($service->getFromDBByCrit([
            'plugin_dockerinventory_connections_id' => $connectionId,
            'name'                                  => $name,
        ]), $name);

        return $service;
    }

    /**
     * @return array<string, string>|null Nom => raison, null sans écart « secret en clair ».
     */
    private function secrets(Service $service): ?array
    {
        $findings = HardeningMapper::decode((string) $service->fields['hardening']) ?? [];
        $finding = array_column($findings, null, 'code')[HardeningMapper::PLAINTEXT_SECRET] ?? null;

        return $finding === null ? null : array_column($finding['variables'] ?? [], 'reason', 'name');
    }

    /**
     * Formes interdites : la valeur, ses morceaux, son codage et ses empreintes.
     *
     * @return list<string>
     */
    private static function forbidden(): array
    {
        $value = self::value();

        return [
            ...self::PIECES, substr(base64_encode($value), 0, 20), md5($value), sha1($value), hash('sha256', $value),
            hash('sha512', $value), strrev($value),
        ];
    }

    private function assertNoValue(string $text, string $where): void
    {
        foreach (self::forbidden() as $forbidden) {
            // Le message ne répète pas le texte examiné.
            $this->assertFalse(stripos($text, $forbidden), $where . ' : valeur d’une variable retrouvée');
        }
    }

    /**
     * Toutes les colonnes de texte de toutes les tables de la base, celles du cœur comprises
     * (historique, événements, tâches automatiques, notifications, tickets, réglages). La base
     * entière est parcourue une fois, dans le test principal ; ailleurs, les tables du plugin et
     * celles du cœur où il peut écrire.
     *
     * @return int Nombre de colonnes examinées.
     */
    private function assertNoValueInDatabase(bool $everywhere = false): int
    {
        global $DB;

        $pattern = implode('|', array_map(
            static fn (string $forbidden): string => preg_quote($forbidden),
            self::forbidden()
        ));

        $columns = [];
        foreach (
            $DB->request([
                'SELECT' => ['TABLE_NAME', 'COLUMN_NAME'],
                'FROM'   => 'information_schema.COLUMNS',
                'WHERE'  => [
                    'TABLE_SCHEMA' => $DB->dbdefault,
                    'DATA_TYPE'    => [
                        'char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext', 'json', 'blob', 'mediumblob',
                        'longblob', 'varbinary',
                    ],
                ],
            ]) as $column
        ) {
            $columns[$column['TABLE_NAME']][] = $column['COLUMN_NAME'];
        }
        foreach (Installer::TABLES as $table) {
            $this->assertArrayHasKey($table, $columns + ['glpi_plugin_dockerinventory_services_nodes' => []], $table);
        }
        $count = 0;
        foreach ($columns as $table => $names) {
            if (!$everywhere && !in_array($table, [...Installer::TABLES, ...self::CORE_TABLES], true)) {
                continue;
            }
            $or = [];
            foreach ($names as $name) {
                $or[] = [$name => ['REGEXP', $pattern]];
                $count++;
            }
            $this->assertSame(0, countElementsInTable($table, ['OR' => $or]), $table . ' : valeur retrouvée');
        }

        return $count;
    }

    private function assertNoValueInLogs(): void
    {
        foreach (self::logFiles() as $file) {
            $this->assertNoValue(
                (string) file_get_contents($file, false, null, $this->logs[$file] ?? 0),
                basename($file)
            );
        }
    }

    /**
     * @param array<string, mixed> $get
     */
    private function open(string $page, array $get): string
    {
        $_GET = $_REQUEST = $get;
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/' . $page);
        } finally {
            $output = (string) ob_get_clean();
            $_GET = $_REQUEST = [];
        }

        return $output;
    }

    private function tab(Service $service): string
    {
        ob_start();
        Hardening::displayTabContentForItem($service);

        return (string) ob_get_clean();
    }

    public function testValueIsFoundNowhereAfterTheImports(): void
    {
        $portainer = $this->importPortainer();
        $kubernetes = $this->importKubernetes();
        $this->assertSame(Connection::STATUS_OK, $portainer['status'], json_encode($portainer['errors']) ?: '');

        // Le contrôle porte sur de vrais constats : noms et raisons des trois sources.
        $expected = [
            '?script?alert??di200????script?_TOKEN' => 'name',
            'DATABASE_URL'                          => 'connection',
            'DB_PASSWORD'                           => 'name',
        ];
        $swarm = $this->service($this->portainerId, 'boutique_web');
        $container = $this->service($this->portainerId, 'sauvegarde-nocturne');
        $this->assertSame($expected, $this->secrets($swarm));
        $this->assertSame($expected, $this->secrets($container));
        $workload = $this->service($this->kubernetesId, 'vitrine');
        // DB_PASSWORD vient de secretKeyRef dans le jeu de données : bonne pratique, sans alerte.
        $this->assertSame(['SMTP_PASSWORD' => 'name'], $this->secrets($workload));
        $this->assertNull($this->secrets($this->service($this->portainerId, 'boutique_db')));
        $this->assertSame(2, $portainer['tickets']['created'] ?? null);
        $this->assertSame(1, $kubernetes['tickets']['created'] ?? null);

        // Contrôle du contrôle : la recherche trouve bien une valeur présente dans la base.
        $this->assertGreaterThan(500, $this->assertNoValueInDatabase(true));
        $canary = $this->connection($this->portainerId);
        $canary->update(['id' => $this->portainerId, 'comment' => 'x' . self::PIECES[1]]);
        try {
            $this->assertNoValueInDatabase();
            $found = false;
        } catch (\PHPUnit\Framework\AssertionFailedError) {
            $found = true;
        }
        $this->assertTrue($found);
        global $DB;
        $DB->update(Connection::getTable(), ['comment' => ''], ['id' => $this->portainerId]);
        $DB->delete('glpi_logs', ['itemtype' => Connection::class, 'items_id' => $this->portainerId]);
        $this->assertNoValueInDatabase();

        $this->assertNoValueInLogs();
        $this->assertNoValue(serialize($_SESSION), 'session');
        $this->assertNoValue((string) json_encode([$portainer, $kubernetes]), 'comptes rendus');
        $this->assertNoValue(
            $this->connection($this->portainerId)->importMessage($portainer)
                . Connection::kubernetesMessage($kubernetes),
            'messages'
        );
        $this->assertNoValue((string) json_encode(Evidence::hardening(1000)), 'API des preuves');
        $this->assertNoValue((string) json_encode(Evidence::riskCombinations(1000)), 'API des combinaisons');

        // Sauvegarde complète des tables du plugin.
        $this->backupDir = GLPI_TMP_DIR . '/dockerinventory-secrets-' . bin2hex(random_bytes(4));
        $backup = new Backup(
            'dockerinventory',
            PLUGIN_DOCKERINVENTORY_VERSION,
            Backup::TABLES,
            Backup::CONFIG_CONTEXTS,
            Backup::RIGHTS,
            $this->backupDir,
            null,
            Backup::NOT_SECRET_COLUMNS
        );
        $name = $backup->create(Backup::REASON_MANUAL);
        $content = (string) gzdecode((string) file_get_contents($this->backupDir . '/' . $name));
        $this->assertStringContainsString('SMTP_PASSWORD', $content);
        $this->assertStringContainsString('check_env_variables', $content);
        $this->assertNoValue($content, 'sauvegarde');

        // Écrans : nom affiché, valeur absente, nom piégé sans effet.
        foreach (
            [
                'onglet'  => $this->tab($swarm),
                'page'    => $this->open('front/version.php', ['view' => 'hardening', 'filter' => '']),
            ] as $where => $html
        ) {
            $this->assertStringContainsString('DB_PASSWORD', $html, $where);
            $this->assertNoValue($html, $where);
            $this->assertStringNotContainsString('<script>alert("di200")', $html, $where);
        }
        $this->assertStringContainsString('data-dockerinventory-env="1"', $this->tab($swarm));
    }

    public function testFailedReadingLeaksNothing(): void
    {
        // Réponse tronquée : l'erreur est un code, jamais le texte reçu.
        $broken = '[{"ID": "x", "Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["DB_PASSWORD=' . self::value();
        $report = (new Importer(static fn (Connection $c): PortainerClient => new PortainerClient(
            'https://portainer.exemple.test:9443',
            'ptr_fictive_cle_secrets',
            static function (string $url) use ($broken): string {
                $path = (string) parse_url($url, PHP_URL_PATH);

                return str_ends_with($path, '/docker/services')
                    ? $broken : PortainerFixture::respond(PortainerFixture::load(), $path);
            }
        )))->import($this->connection($this->portainerId));
        $this->assertNotSame([], $report['errors']);
        $this->assertNoValue((string) json_encode($report), 'compte rendu');
        $this->assertNoValueInDatabase();
        $this->assertNoValueInLogs();
    }

    public function testNamesFromTheDatabaseAreEscaped(): void
    {
        // Nom non nettoyé écrit dans la base, puis ticket : l'affichage échappe toujours.
        $this->importPortainer();
        $service = $this->service($this->portainerId, 'boutique_web');
        $rendered = \Glpi\Application\View\TemplateRenderer::getInstance()->render(
            '@dockerinventory/env_ticket_content.html.twig',
            ['service' => self::SCRIPT, 'stack' => self::SCRIPT, 'service_url' => '',
                'variables' => [['name' => self::SCRIPT, 'reason' => 'motif']]]
        ) . \Glpi\Application\View\TemplateRenderer::getInstance()->render(
            '@dockerinventory/env_ticket_followup.html.twig',
            ['service_url' => '', 'variables' => [], 'removed' => [self::SCRIPT]]
        );
        $this->assertSame(4, substr_count($rendered, '&lt;script&gt;alert('));
        $this->assertStringNotContainsString('<script>', $rendered);

        $described = Hardening::describe($service->fields);
        $described['findings'] = array_values(array_filter(
            $described['findings'],
            static fn (array $f): bool => $f['code'] === HardeningMapper::PLAINTEXT_SECRET
        ));
        $described['findings'][0]['variables'][0]['name'] = self::SCRIPT;
        $html = \Glpi\Application\View\TemplateRenderer::getInstance()->render(
            '@dockerinventory/_hardening_rows.html.twig',
            ['service' => $described, 'show_service' => false] + Hardening::viewContext()
        );
        $this->assertStringContainsString('&lt;script&gt;alert(', $html);
        $this->assertStringNotContainsString(self::SCRIPT, $html);
    }

    public function testOptionIsOffByDefaultAndTurningItOffRemovesTheFindings(): void
    {
        $defaults = new Connection();
        $id = (int) $defaults->add([
            'name' => 'Portainer par défaut', 'entities_id' => $this->entityId, 'is_active' => 0,
            'url'  => 'https://portainer.exemple.test', 'api_key' => 'ptr_fictive_cle_defaut',
        ]);
        $this->assertFalse($this->connection($id)->checksEnvironment());
        $defaults->delete(['id' => $id], true);
        // Sans objet pour une source qui n'importe pas de service.
        $wud = new Connection();
        $id = (int) $wud->add([
            'name' => 'WUD secrets', 'type' => Connection::TYPE_WUD, 'entities_id' => $this->entityId,
            'url'  => 'https://wud.exemple.test', 'check_env_variables' => 1, 'is_active' => 0,
        ]);
        $this->assertSame(0, (int) $this->connection($id)->fields['check_env_variables']);
        $wud->delete(['id' => $id], true);

        $this->importPortainer();
        $before = $this->service($this->portainerId, 'boutique_web');
        $this->assertNotNull($this->secrets($before));
        $others = HardeningMapper::withoutSecrets(HardeningMapper::decode((string) $before->fields['hardening']) ?? []);

        // Modifier autre chose ne retire rien ; désactiver l'option retire ces constats seulement.
        $connection = $this->connection($this->portainerId);
        $this->assertTrue($connection->update(['id' => $this->portainerId, 'comment' => 'test']));
        $this->assertNotNull($this->secrets($this->service($this->portainerId, 'boutique_web')));
        $this->assertTrue($connection->update(['id' => $this->portainerId, 'check_env_variables' => 0]));
        $after = $this->service($this->portainerId, 'boutique_web');
        $this->assertNull($this->secrets($after));
        $this->assertSame($others, HardeningMapper::decode((string) $after->fields['hardening']));
        $this->assertStringContainsString('data-dockerinventory-env="0"', $this->tab($after));

        // Option désactivée : rien n'est examiné à l'import, aucun ticket.
        $report = $this->importPortainer();
        $this->assertArrayNotHasKey('tickets', $report);
        $this->assertNull($this->secrets($this->service($this->portainerId, 'boutique_web')));
        $this->assertNoValueInDatabase();
    }

    public function testTicketFollowsTheVariablesAndTheException(): void
    {
        $followups = static fn (int $id): int => countElementsInTable(
            'glpi_itilfollowups',
            ['itemtype' => \Ticket::class, 'items_id' => $id]
        );
        $this->assertSame(2, $this->importPortainer()['tickets']['created'] ?? null);
        $service = $this->service($this->portainerId, 'boutique_web');
        $ticket = UpdateTickets::ticketFor((int) $service->getID(), EnvTickets::TABLE);
        $this->assertNotNull($ticket);
        $this->assertStringContainsString($ticket['name'], html_entity_decode($this->tab($service)));
        $glpiTicket = new \Ticket();
        $this->assertTrue($glpiTicket->getFromDB($ticket['id']));
        $this->assertSame($this->entityId, (int) $glpiTicket->fields['entities_id']);
        $this->assertStringContainsString('DATABASE_URL', (string) $glpiTicket->fields['content']);

        // Sans le droit de lire ce ticket, l'onglet n'en montre rien, le constat reste affiché.
        global $DB;
        $right = $_SESSION['glpiactiveprofile']['ticket'];
        $DB->update('glpi_tickets', ['users_id_recipient' => 0], ['id' => $ticket['id']]);
        $_SESSION['glpiactiveprofile']['ticket'] = \Ticket::READMY;
        try {
            $html = html_entity_decode($this->tab($service));
        } finally {
            $_SESSION['glpiactiveprofile']['ticket'] = $right;
        }
        $this->assertStringNotContainsString($ticket['name'], $html);
        $this->assertStringContainsString('DB_PASSWORD', $html);

        // Même situation : ni doublon, ni suivi.
        $same = $this->importPortainer()['tickets'] ?? [];
        $this->assertSame([0, 0], [$same['created'], $same['followups']]);

        // Exception en cours : le risque est accepté, rien n'est ajouté au ticket.
        $today = substr((string) $_SESSION['glpi_currenttime'], 0, 10);
        $id = (int) $service->getID();
        $this->assertSame('', HardeningException::record($id, HardeningMapper::PLAINTEXT_SECRET, 'Motif', $today));
        $this->importPortainer(['API_TOKEN=' . self::value()]);
        $this->assertSame(0, $followups($ticket['id']));

        // Exception supprimée : un suivi, avec la nouvelle liste.
        $exception = new HardeningException();
        $this->assertTrue($exception->getFromDBByCrit(['plugin_dockerinventory_services_id' => $id]));
        $this->assertTrue(HardeningException::remove((int) $exception->getID()));
        $this->importPortainer(['API_TOKEN=' . self::value()]);
        $this->assertSame(1, $followups($ticket['id']));

        // Tout est corrigé : un dernier suivi, le statut du ticket ne change pas.
        $status = (int) $glpiTicket->fields['status'];
        $this->importPortainer(['API_TOKEN_FILE=/run/secrets/api']);
        $this->importPortainer(['API_TOKEN_FILE=/run/secrets/api']);
        $this->assertSame(2, $followups($ticket['id']));
        $this->assertTrue($glpiTicket->getFromDB($ticket['id']));
        $this->assertSame($status, (int) $glpiTicket->fields['status']);
        $this->assertNoValueInDatabase();

        // Service supprimé : son suivi de ticket aussi.
        $service->delete(['id' => $id], true);
        $this->assertSame(0, countElementsInTable(EnvTickets::TABLE, ['plugin_dockerinventory_services_id' => $id]));
        $glpiTicket->delete(['id' => $ticket['id']], true);
    }

    public function testExposedServiceWithAPlainTextSecretIsACombination(): void
    {
        $setting = RiskCombination::scopeSetting();
        RiskCombination::saveScopeSetting(CombinationRules::SCOPE_HOST);
        try {
            $this->importPortainer();
            // boutique_web publie son port 443 sur toutes les adresses de l'hôte.
            $service = $this->service($this->portainerId, 'boutique_web');
            $id = (int) $service->getID();
            $codes = array_column(RiskCombination::forServices([$id => $service->fields])[$id] ?? [], 'code');
            $this->assertContains(CombinationRules::PLAINTEXT_SECRET, $codes);

            $today = substr((string) $_SESSION['glpi_currenttime'], 0, 10);
            $this->assertSame('', HardeningException::record($id, HardeningMapper::PLAINTEXT_SECRET, 'Motif', $today));
            $codes = array_column(RiskCombination::forServices([$id => $service->fields])[$id] ?? [], 'code');
            $this->assertNotContains(CombinationRules::PLAINTEXT_SECRET, $codes);
        } finally {
            RiskCombination::saveScopeSetting($setting);
        }
    }
}

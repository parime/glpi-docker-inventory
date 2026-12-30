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
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\Harbor\ArtifactFindings;
use GlpiPlugin\Dockerinventory\Harbor\HarborImporter;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\Harbor\ImageSignature;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\ProductMap;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\NucleiFinding;
use GlpiPlugin\Dockerinventory\NucleiScan;
use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;
use GlpiPlugin\Dockerinventory\Ticket\EnvTickets;
use GlpiPlugin\Dockerinventory\Ticket\EolTickets;
use GlpiPlugin\Dockerinventory\Ticket\VulnTickets;
use Migration;
use PHPUnit\Framework\TestCase;

/**
 * Mise à jour depuis la 0.3.0 (#25) : les tables des stacks et des services sont ramenées à leur
 * forme 0.3.0, avec une stack et un service Swarm, puis l'installateur est relancé.
 */
final class InstallerTest extends TestCase
{
    private const STACKS = 'glpi_plugin_dockerinventory_stacks';

    /** Connexion fictive, sans ligne dans la table des connexions. */
    private const CONNECTION = 999001;

    private PluginSchemaSnapshot $snapshot;

    /**
     * Ces tests changent le schéma des tables réelles du plugin (colonnes, clés, tables) : copie de
     * sauvegarde avant chaque test, remise en état après, même en cas d'échec (#113).
     */
    protected function setUp(): void
    {
        $this->snapshot = new PluginSchemaSnapshot();
        try {
            $this->snapshot->take();
        } catch (\Throwable $e) {
            $this->snapshot->restore();
            throw $e;
        }
    }

    protected function tearDown(): void
    {
        $this->snapshot->restore();
    }

    public function testUpgradeFrom030KeepsSwarmRowsAndAddsComposeColumns(): void
    {
        global $DB;

        $this->downgradeTo030();
        $this->assertFalse($DB->fieldExists(self::STACKS, 'compose_project', false));
        $this->assertFalse($DB->fieldExists(Service::getTable(), 'kind', false));
        $DB->insert(self::STACKS, [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'endpoint_uid'                          => 1,
            'stack_uid'                             => 11,
            'name'                                  => 'boutique',
        ]);
        $DB->insert(Service::getTable(), [
            'name'                                  => 'boutique_web',
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'endpoint_uid'                          => 1,
            'service_uid'                           => 'svc-boutique-web',
            'stack_name'                            => 'boutique',
            'image'                                 => 'boutique/web',
            'tag'                                   => '2.4.1',
        ]);

        $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));

        foreach (['kind', 'compose_project'] as $field) {
            $this->assertTrue($DB->fieldExists(self::STACKS, $field, false), $field);
        }
        foreach (['kind', 'volumes', 'state', 'restart_policy', 'container_uids', 'container_names'] as $field) {
            $this->assertTrue($DB->fieldExists(Service::getTable(), $field, false), $field);
        }
        $stack = $DB->request(['FROM' => self::STACKS, 'WHERE' => [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
        ]])->current();
        $this->assertSame('swarm', $stack['kind']);
        $this->assertSame('', $stack['compose_project']);
        $service = $DB->request(['FROM' => Service::getTable(), 'WHERE' => [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
        ]])->current();
        $this->assertSame('swarm', $service['kind']);
        $this->assertSame('2.4.1', $service['tag']);

        // Deux projets Compose hors Portainer (stack_uid 0) sur le même hôte : acceptés.
        foreach (['wiki-interne', 'outils-labo'] as $project) {
            $this->assertTrue((bool) $DB->insert(self::STACKS, [
                'plugin_dockerinventory_connections_id' => self::CONNECTION,
                'endpoint_uid'                          => 2,
                'stack_uid'                             => 0,
                'kind'                                  => 'compose',
                'compose_project'                       => $project,
                'name'                                  => $project,
            ]));
        }
        // Identifiant de service Compose plus long que les 64 caractères de la 0.3.0.
        $uid = 'compose:2:' . str_repeat('projet-fictif-', 6) . ':service';
        $DB->insert(Service::getTable(), [
            'name'                                  => 'service',
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'service_uid'                           => $uid,
            'kind'                                  => 'compose',
        ]);
        $this->assertSame(1, countElementsInTable(Service::getTable(), ['service_uid' => $uid]));

        // Relancer l'installateur (mise à jour suivante) ne change rien.
        $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
        $this->assertSame(3, countElementsInTable(self::STACKS, [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
        ]));
    }

    /**
     * Mise à jour depuis la 0.4.0 (#26) : tables de la fin de support, correspondances fournies,
     * réglages des tickets de fin de support (désactivés) et tâche automatique quotidienne ; la
     * source reste désactivée.
     */
    public function testUpgradeFrom040AddsEndOfSupport(): void
    {
        global $DB;

        foreach ([LifecycleProduct::getTable(), LifecycleChecker::CACHE_TABLE, EolTickets::TABLE] as $table) {
            $DB->dropTable($table, true);
        }
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        $migration->dropField(Connection::getTable(), 'ticket_eol_enabled');
        $migration->dropField(Connection::getTable(), 'ticket_eol_days');
        $migration->migrationOneTable(Connection::getTable());
        Settings::delete();
        \CronTask::unregister('dockerinventory');

        $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));

        foreach ([LifecycleProduct::getTable(), LifecycleChecker::CACHE_TABLE, EolTickets::TABLE] as $table) {
            $this->assertTrue($DB->tableExists($table, false), $table);
        }
        $this->assertTrue($DB->fieldExists(Connection::getTable(), 'ticket_eol_enabled', false));
        $this->assertTrue($DB->fieldExists(Connection::getTable(), 'ticket_eol_days', false));
        $this->assertSame(count(ProductMap::DEFAULTS), countElementsInTable(LifecycleProduct::getTable()));
        $this->assertSame(1, countElementsInTable(
            LifecycleProduct::getTable(),
            ['image' => 'postgres', 'product' => 'postgresql', 'is_default' => 1]
        ));
        $this->assertFalse(Settings::enabled());
        $this->assertSame(Settings::DEFAULT_WARNING_DAYS, Settings::warningDays());
        $this->assertSame(1, countElementsInTable('glpi_crontasks', [
            'itemtype' => LifecycleProduct::class,
            'name'     => LifecycleProduct::CRON_NAME,
        ]));

        // Correspondance supprimée par l'administrateur : pas rajoutée à la mise à jour suivante.
        $DB->delete(LifecycleProduct::getTable(), ['image' => 'postgres']);
        $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
        $this->assertSame(0, countElementsInTable(LifecycleProduct::getTable(), ['image' => 'postgres']));
    }

    /**
     * Mise à jour depuis la 0.5.0 (#9) : tables de Harbor (projets, artefacts) et des tickets de
     * vulnérabilité, réglages des tickets (désactivés), dernière lecture de Harbor, tâche
     * automatique ; les connexions existantes sont gardées.
     */
    public function testUpgradeFrom050AddsHarbor(): void
    {
        global $DB;

        $connectionId = (int) (new Connection())->add([
            'name'    => 'Portainer fictif (mise à jour 0.5.0)',
            'url'     => 'https://portainer.exemple.test:9443',
            'api_key' => 'ptr_fictive_cle_migration',
        ]);
        $this->assertGreaterThan(0, $connectionId);
        try {
            foreach ([HarborImporter::PROJECTS_TABLE, HarborArtifact::getTable(), VulnTickets::TABLE] as $table) {
                $DB->dropTable($table, true);
            }
            $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
            $fields = ['ticket_vuln_enabled', 'ticket_vuln_severity', 'last_scan_date', 'last_scan_status',
                'last_scan_report'];
            foreach ($fields as $field) {
                $migration->dropField(Connection::getTable(), $field);
            }
            $migration->migrationOneTable(Connection::getTable());
            \CronTask::unregister('dockerinventory');
            $this->assertFalse($DB->fieldExists(Connection::getTable(), 'ticket_vuln_enabled', false));

            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));

            foreach ([HarborImporter::PROJECTS_TABLE, HarborArtifact::getTable(), VulnTickets::TABLE] as $table) {
                $this->assertTrue($DB->tableExists($table, false), $table);
            }
            foreach ($fields as $field) {
                $this->assertTrue($DB->fieldExists(Connection::getTable(), $field, false), $field);
            }
            $connection = new Connection();
            $this->assertTrue($connection->getFromDB($connectionId));
            $this->assertSame(0, (int) $connection->fields['ticket_vuln_enabled']);
            $this->assertSame('critical', $connection->fields['ticket_vuln_severity']);
            $this->assertSame('https://portainer.exemple.test:9443', $connection->fields['url']);
            $this->assertSame(1, countElementsInTable('glpi_crontasks', [
                'itemtype' => Connection::class,
                'name'     => Installer::CRON_HARBOR,
            ]));
            $this->assertSame([], HarborSettings::configuredHosts());
        } finally {
            (new Connection())->delete(['id' => $connectionId], true);
        }
    }

    /**
     * Adresse en champs séparés (#143) : l'hôte, le port et le chemin des connexions existantes
     * sont déduits de leur adresse complète ; « Utiliser HTTP » ne reste coché que pour une adresse
     * en http ; relancer la mise à jour ne change plus rien.
     */
    public function testUpgradeSplitsStoredAddresses(): void
    {
        global $DB;

        $table = Connection::getTable();
        $ids = [];
        foreach (
            [
                'harbor'  => [Connection::TYPE_HARBOR, 'https://harbor.exemple.test:8443', 1],
                'wud'     => [Connection::TYPE_WUD, 'http://wud.exemple.test:3000/wud', 1],
                'k8s'     => [Connection::TYPE_KUBERNETES, 'https://[2001:db8::6]:6443', 0],
            ] as $key => [$type, $url, $allowHttp]
        ) {
            $ids[$key] = (int) (new Connection())->add([
                'name'       => 'Adresse fictive (mise à jour) ' . $key,
                'type'       => $type,
                'is_active'  => 0,
                'url'        => $url,
                'allow_http' => str_starts_with($url, 'http:') ? 1 : 0,
                'api_key'    => 'cle_fictive_migration',
            ]);
            $this->assertGreaterThan(0, $ids[$key], $key);
            // Forme d'avant : « Autoriser HTTP » pouvait rester coché sur une adresse en https.
            $DB->update($table, ['allow_http' => $allowHttp], ['id' => $ids[$key]]);
        }
        try {
            $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
            foreach (['host', 'port', 'base_path'] as $field) {
                $migration->dropField($table, $field);
            }
            $migration->migrationOneTable($table);
            $this->assertFalse($DB->fieldExists($table, 'host', false));

            $expected = [
                'harbor' => ['harbor.exemple.test', 8443, '', 0, 'https://harbor.exemple.test:8443'],
                'wud'    => ['wud.exemple.test', 3000, '/wud', 1, 'http://wud.exemple.test:3000/wud'],
                'k8s'    => ['2001:db8::6', 6443, '', 0, 'https://[2001:db8::6]:6443'],
            ];
            for ($run = 1; $run <= 2; $run++) {
                $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
                foreach ($expected as $key => [$host, $port, $path, $allowHttp, $url]) {
                    $connection = new Connection();
                    $this->assertTrue($connection->getFromDB($ids[$key]));
                    $this->assertSame($host, $connection->fields['host'], $key . ' ' . $run);
                    $this->assertSame($port, (int) $connection->fields['port'], $key . ' ' . $run);
                    $this->assertSame($path, $connection->fields['base_path'], $key . ' ' . $run);
                    $this->assertSame($allowHttp, (int) $connection->fields['allow_http'], $key . ' ' . $run);
                    $this->assertSame($url, $connection->fields['url'], $key . ' ' . $run);
                }
            }
        } finally {
            foreach ($ids as $id) {
                (new Connection())->delete(['id' => $id], true);
            }
        }
    }

    /**
     * #91 : mise à jour depuis la 0.21.0, sans date de construction des images ; la colonne revient
     * dans les trois tables (services, versions, artefacts Harbor), vide, et le seuil par défaut
     * (90 jours) s'applique tant qu'il n'est pas réglé. Deux passages : migration idempotente.
     */
    public function testUpgradeFrom021AddsImageAge(): void
    {
        global $DB;

        $tables = [Service::getTable(), ImageVersion::getTable(), HarborArtifact::getTable()];
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        foreach ($tables as $table) {
            $migration->dropField($table, 'image_created');
            $migration->migrationOneTable($table);
            $this->assertFalse($DB->fieldExists($table, 'image_created', false), $table);
        }
        \Config::deleteConfigurationValues(Settings::CONTEXT, [Settings::IMAGE_MAX_AGE]);
        Settings::reset();

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            foreach ($tables as $table) {
                $this->assertTrue($DB->fieldExists($table, 'image_created', false), $table . ' ' . $run);
            }
        }
        $this->assertSame(Settings::DEFAULT_IMAGE_MAX_AGE, Settings::imageMaxAge());

        // Réglage enregistré, borné, et conservé quand un appel ne le donne pas.
        Settings::save(false, Settings::DEFAULT_WARNING_DAYS, 99999);
        $this->assertSame(Settings::MAX_DAYS, Settings::imageMaxAge());
        Settings::save(false, Settings::DEFAULT_WARNING_DAYS);
        $this->assertSame(Settings::MAX_DAYS, Settings::imageMaxAge());
        Settings::save(false, Settings::DEFAULT_WARNING_DAYS, -5);
        $this->assertSame(0, Settings::imageMaxAge());
    }

    /**
     * #82 : mise à jour depuis la 0.31.0, sans les colonnes des conteneurs LXC ; schéma identique à une
     * installation neuve. Deux passages : migration idempotente.
     */
    public function testUpgradeFrom031AddsProxmoxColumns(): void
    {
        $fresh = self::schema();
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        foreach (['os_name', 'os_version', 'os_product', 'computers_id', 'lxc'] as $field) {
            $migration->dropField(Service::getTable(), $field);
        }
        $migration->migrationOneTable(Service::getTable());
        $migration->dropField(Connection::getTable(), 'pve_templates');
        $migration->migrationOneTable(Connection::getTable());

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($fresh, self::schema());
        }
    }

    /**
     * @return list<string> Définition des tables des connexions et des services.
     */
    private static function schema(): array
    {
        global $DB;

        return array_map(static function (string $table) use ($DB): string {
            $row = $DB->doQuery('SHOW CREATE TABLE ' . $DB::quoteName($table))->fetch_row();

            // MySQL n'écrit pas toujours le jeu de caractères d'une colonne, même s'il est celui de la table.
            $ignored = '/ AUTO_INCREMENT=\d+| CHARACTER SET utf8mb4(?= COLLATE)/';

            return (string) preg_replace($ignored, '', (string) $row[1]);
        }, [Connection::getTable(), Service::getTable()]);
    }

    /**
     * #89 : mise à jour depuis la 0.23.0, sans les rapports de Trivy Operator ; les colonnes de la
     * connexion (lecture à chaque import, dernière lecture) et la connexion d'origine des analyses
     * reviennent, désactivées et à 0. Deux passages : migration idempotente.
     */
    public function testUpgradeFrom023AddsTrivyOperator(): void
    {
        global $DB;

        $fields = [
            Connection::getTable() => [
                'k8s_trivy_operator', 'last_trivy_date', 'last_trivy_status', 'last_trivy_report',
            ],
            ImageScan::getTable()  => ['plugin_dockerinventory_connections_id'],
        ];
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        foreach ($fields as $table => $columns) {
            foreach ($columns as $column) {
                $migration->dropField($table, $column);
            }
            $migration->migrationOneTable($table);
            foreach ($columns as $column) {
                $this->assertFalse($DB->fieldExists($table, $column, false), $column);
            }
        }

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            foreach ($fields as $table => $columns) {
                foreach ($columns as $column) {
                    $this->assertTrue($DB->fieldExists($table, $column, false), $column . ' ' . $run);
                }
            }
        }
    }

    /**
     * #200 : mise à jour depuis la 0.24.0, sans l'option des variables d'environnement ni la table
     * de suivi de ses tickets ; option désactivée, et même schéma qu'une installation neuve (la
     * structure d'avant le test). Deux passages : migration idempotente.
     */
    public function testUpgradeFrom024AddsEnvironmentSecrets(): void
    {
        global $DB;

        $structure = self::structure(...);
        $tables = [Connection::getTable(), EnvTickets::TABLE];
        $before = array_map($structure, $tables);
        $DB->dropTable(EnvTickets::TABLE, true);
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        $migration->dropField(Connection::getTable(), 'check_env_variables');
        $migration->migrationOneTable(Connection::getTable());
        $this->assertFalse($DB->fieldExists(Connection::getTable(), 'check_env_variables', false));

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, array_map($structure, $tables), 'passage ' . $run);
        }
        $this->assertContains(EnvTickets::TABLE, Installer::TABLES);
        $this->assertMatchesRegularExpression("/`check_env_variables` tinyint\S* NOT NULL DEFAULT '?0\b/", $before[0]);
    }

    /**
     * #74 : mise à jour depuis une version sans les tables des constats Nuclei ; même schéma qu'une
     * installation neuve. Deux passages : installation idempotente.
     */
    public function testUpgradeAddsNucleiTables(): void
    {
        global $DB;

        $tables = [NucleiScan::getTable(), NucleiFinding::getTable()];
        $structure = static fn (string $table): string => (string) preg_replace(
            '/ AUTO_INCREMENT=\d+/',
            '',
            (string) $DB->doQuery('SHOW CREATE TABLE ' . $DB->quoteName($table))->fetch_row()[1]
        );
        $before = array_map($structure, $tables);
        foreach ($tables as $table) {
            $this->assertContains($table, Installer::TABLES);
            $DB->dropTable($table, true);
        }
        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, array_map($structure, $tables), 'passage ' . $run);
        }
    }

    /**
     * #76 : mise à jour depuis la 0.29.0, sans la signature des images ; elle revient vide (« non
     * vérifiée ») pour les artefacts déjà lus, et le schéma est celui d'une installation neuve. Deux
     * passages : migration idempotente.
     */
    public function testUpgradeFrom029AddsImageSignature(): void
    {
        global $DB;

        $table = HarborArtifact::getTable();
        $before = self::structure($table);
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        $migration->dropField($table, 'signature');
        $migration->migrationOneTable($table);
        $this->assertFalse($DB->fieldExists($table, 'signature', false));
        $DB->insert($table, [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'repository'                            => 'outils/wiki',
            'digest'                                => 'sha256:' . str_repeat('d', 64),
        ]);

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, self::structure($table), 'passage ' . $run);
        }
        $row = $DB->request(['FROM' => $table, 'WHERE' => [
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
        ]])->current();
        $this->assertSame(ImageSignature::UNVERIFIED, $row['signature']);
    }

    /**
     * #86 : mise à jour depuis une version sans le récapitulatif périodique ; même schéma qu'une
     * installation neuve, envoi désactivé, une seule notification. Deux passages.
     */
    public function testUpgradeFrom030AddsPeriodicDigest(): void
    {
        global $DB;

        $table = Digest::getTable();
        $before = self::structure($table);
        $DB->dropTable($table, true);
        $this->assertContains($table, Installer::TABLES);

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, self::structure($table), 'passage ' . $run);
        }
        $this->assertSame(1, countElementsInTable('glpi_notifications', ['itemtype' => Digest::class]));
        $this->assertSame(1, countElementsInTable('glpi_crontasks', ['itemtype' => Digest::class]));
    }

    /**
     * #77, #79, #92 et #93 : mise à jour depuis la 0.32.0 ; mêmes tables qu'une installation neuve, options
     * désactivées, services encore non évalués. Deux passages.
     */
    public function testUpgradeFrom032AddsFixableDetailsAndSizing(): void
    {
        global $DB;

        $connections = Connection::getTable();
        $services = Service::getTable();
        $tables = [$connections, $services, UsageStore::TABLE, ArtifactFindings::TABLE, ImageSbom::getTable(),
            RuntimeAlert::getTable()];
        $before = array_map(self::structure(...), $tables);
        foreach (array_slice($tables, 2) as $table) {
            $this->assertContains($table, Installer::TABLES);
            $DB->dropTable($table, true);
        }
        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        $removed = [
            $connections => ['harbor_details', 'measure_usage', 'harbor_sbom', 'falco_priority', 'falco_retention',
                'falco_ticket_priority', 'falco_cursor', 'client_certificate'],
            $services    => ['resources', 'sizing_status', 'limits_status'],
        ];
        foreach ($removed as $table => $fields) {
            foreach ($fields as $field) {
                $migration->dropField($table, $field);
            }
            $migration->migrationOneTable($table);
            $this->assertFalse($DB->fieldExists($table, $fields[0], false));
        }
        $DB->insert($services, [
            'name'                                  => 'service-032',
            'plugin_dockerinventory_connections_id' => self::CONNECTION,
            'service_uid'                           => 'svc-032',
        ]);

        for ($run = 1; $run <= 2; $run++) {
            $this->assertTrue((new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION)));
            $this->assertSame($before, array_map(self::structure(...), $tables), 'passage ' . $run);
        }
        $row = $DB->request(['FROM' => $services, 'WHERE' => ['service_uid' => 'svc-032']])->current();
        $this->assertSame(['', ''], [$row['sizing_status'], $row['limits_status']]);
        $this->assertSame(0, countElementsInTable($connections, [
            'OR' => ['harbor_details' => 1, 'measure_usage' => 1, 'harbor_sbom' => 1],
        ]));
        $this->assertSame(0, countElementsInTable($connections, ['falco_ticket_priority' => ['<>', -1]]));
    }

    private static function structure(string $table): string
    {
        global $DB;

        $row = $DB->doQuery('SHOW CREATE TABLE ' . $DB->quoteName($table))->fetch_row();

        // MySQL 8.0 répète ou non le jeu de caractères d'une colonne ; l'interclassement, comparé, le fixe déjà.
        return (string) preg_replace('/ AUTO_INCREMENT=\d+| CHARACTER SET \w+(?= COLLATE)/', '', (string) $row[1]);
    }

    /**
     * Forme 0.3.0 des tables des stacks et des services (colonnes et clé d'unicité).
     */
    private function downgradeTo030(): void
    {
        global $DB;

        // Tables vidées (rendues par la copie de sauvegarde) : des stacks Compose déjà importées
        // (stack_uid 0) empêcheraient de recréer la clé d'unicité de la 0.3.0.
        $DB->delete(self::STACKS, ['id' => ['>', 0]]);
        $DB->delete(Service::getTable(), ['id' => ['>', 0]]);

        $migration = new Migration(PLUGIN_DOCKERINVENTORY_VERSION);
        $migration->dropKey(self::STACKS, 'unicity');
        $migration->dropField(self::STACKS, 'kind');
        $migration->dropField(self::STACKS, 'compose_project');
        $migration->migrationOneTable(self::STACKS);
        $migration->addKey(self::STACKS, ['plugin_dockerinventory_connections_id', 'stack_uid'], 'unicity', 'UNIQUE');
        $migration->migrationOneTable(self::STACKS);

        $services = Service::getTable();
        $migration->dropKey($services, 'kind');
        foreach (['kind', 'volumes', 'state', 'restart_policy', 'container_uids', 'container_names'] as $field) {
            $migration->dropField($services, $field);
        }
        $migration->changeField($services, 'service_uid', 'service_uid', "varchar(64) NOT NULL DEFAULT ''");
        $migration->migrationOneTable($services);
        $this->assertFalse($DB->fieldExists($services, 'volumes', false));
    }
}

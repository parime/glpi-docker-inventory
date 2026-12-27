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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Install\Backup;
use GlpiPlugin\Dockerinventory\Install\BackupException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Rules of the common "Backup" component (#37) that need no database: what belongs to the plugin,
 * which names are secrets, file names, plugin state after a restore, accepted table structures.
 */
final class BackupRulesTest extends TestCase
{
    /**
     * @param list<string> $tables
     * @param list<string> $contexts
     */
    private static function backup(array $tables = [], array $contexts = ['plugin:dockerinventory']): Backup
    {
        return new Backup('dockerinventory', '1.2.0', $tables, $contexts, ['plugin_dockerinventory'], '/backups', 'k');
    }

    public function testDeclarationsMustBelongToThePlugin(): void
    {
        $backup = self::backup(
            ['glpi_plugin_dockerinventory_items'],
            ['plugin:dockerinventory', 'plugin:dockerinventory:mail'],
        );
        $this->assertSame('/backups', $backup->directory);
        $this->assertSame('k', $backup->signingKey());
        $table = 'glpi_plugin_dockerinventory_items';
        $column = [$table . '.secrets'];
        $declared = new Backup('dockerinventory', '1.0', [$table], [], [], '/b', null, $column);
        $this->assertSame($column, $declared->notSecretColumns);

        foreach (
            [
                fn () => new Backup('Mon-plugin', '1.0.0', [], [], [], '/b'),
                fn () => self::backup(['glpi_users']),
                fn () => self::backup(['glpi_plugin_otherplugin_items']),
                fn () => self::backup([], ['core']),
                fn () => self::backup([], ['plugin:dockerinventoryx']),
                // Colonne déclarée sans secret : seulement dans une table déclarée du plugin.
                fn () => new Backup('dockerinventory', '1.0.0', [], [], [], '/b', null, ['glpi_users.password']),
            ] as $i => $build
        ) {
            try {
                $build();
                $this->fail("Declaration $i accepted");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testPathAcceptsOnlyAFileNameOfTheDirectory(): void
    {
        $name = 'manual-20260101-120000.jsonl.gz';
        $this->assertSame('/backups/' . $name, self::backup()->path($name));

        $this->expectException(BackupException::class);
        self::backup()->path('../config/glpicrypt.key');
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function secretNames(): iterable
    {
        yield 'password' => ['password', true];
        yield 'smtp passwd' => ['smtp_passwd', true];
        yield 'api key' => ['api_key', true];
        yield 'apikey' => ['ApiKey', true];
        yield 'token' => ['access_token', true];
        yield 'secret' => ['client_secret', true];
        yield 'private key' => ['private_key', true];
        yield 'credentials' => ['credentials', true];
        yield 'name' => ['name', false];
        yield 'label' => ['example_label', false];
        yield 'version check' => ['version_check', false];
    }

    #[DataProvider('secretNames')]
    public function testSecretNames(string $name, bool $secret): void
    {
        $this->assertSame($secret, Backup::isSecretName($name));
    }

    public function testFileNames(): void
    {
        $time = (int) mktime(13, 14, 15, 2, 3, 2026);

        $this->assertSame(
            'pre-update-1.2.0-beta.jsonl.gz',
            Backup::fileName(Backup::REASON_PRE_UPDATE, '1.2.0-BETA', $time),
        );
        $this->assertSame('pre-update-1.2.0-x.jsonl.gz', Backup::fileName(Backup::REASON_PRE_UPDATE, '1.2.0/x', $time));
        $this->assertSame(
            'uninstall-20260203-131415.jsonl.gz',
            Backup::fileName(Backup::REASON_UNINSTALL, '1.2.0', $time),
        );
        $this->assertSame('manual-20260203-131415.jsonl.gz', Backup::fileName(Backup::REASON_MANUAL, '1.2.0', $time));
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function states(): iterable
    {
        yield 'same version' => [['reason' => 'manual', 'version' => '1.2.0'], Backup::STATE_KEEP];
        yield 'older data' => [['reason' => 'uninstall', 'version' => '1.1.9'], Backup::STATE_UPDATE];
        yield 'newer data' => [['reason' => 'uninstall', 'version' => '1.3.0'], Backup::STATE_REFUSE];
        yield 'before migration' => [['reason' => 'pre-update', 'version' => '1.2.0'], Backup::STATE_UPDATE];
        yield 'before a newer migration' => [['reason' => 'pre-update', 'version' => '1.3.0'], Backup::STATE_UPDATE];
        // Copies with the data version (#46): the decision follows the data, not the target.
        yield 'copy of older data' => [
            ['reason' => 'pre-update', 'version' => '1.1.0', 'target' => '1.2.0'],
            Backup::STATE_UPDATE,
        ];
        yield 'copy restored on the code of its data' => [
            ['reason' => 'pre-update', 'version' => '1.2.0', 'target' => '1.3.0'],
            Backup::STATE_KEEP,
        ];
        yield 'copy of newer data' => [
            ['reason' => 'pre-update', 'version' => '1.3.0', 'target' => '1.4.0'],
            Backup::STATE_REFUSE,
        ];
        yield 'copy of unknown data version' => [
            ['reason' => 'pre-update', 'version' => '', 'target' => '1.2.0'],
            Backup::STATE_UPDATE,
        ];
    }

    /** @param array<string, string> $header */
    #[DataProvider('states')]
    public function testStateAfterRestore(array $header, string $expected): void
    {
        $this->assertSame($expected, Backup::stateAfterRestore($header, '1.2.0'));
    }

    public function testHeaderCarriesTheDataVersionAndTheTargetVersion(): void
    {
        $this->assertSame(
            [
                'plugin'  => 'dockerinventory',
                'version' => '0.22.2',
                'reason'  => 'pre-update',
                'created' => 'now',
                'target'  => '0.23.0',
            ],
            Backup::header('dockerinventory', Backup::REASON_PRE_UPDATE, '0.23.0', '0.22.2', 'now'),
        );
        // Data version not recorded yet: unknown, never the target version.
        $unknown = Backup::header('dockerinventory', Backup::REASON_PRE_UPDATE, '0.23.0', '', 'now');
        $this->assertSame('', $unknown['version']);
        $manual = Backup::header('dockerinventory', Backup::REASON_MANUAL, '0.23.0', null, 'now');
        $this->assertSame('0.23.0', $manual['version']);
        $this->assertArrayNotHasKey('target', $manual);
        $uninstall = Backup::header('dockerinventory', Backup::REASON_UNINSTALL, '0.23.0', '0.22.2', 'now');
        $this->assertSame('0.22.2', $uninstall['version']);
    }

    /**
     * @return iterable<string, array{array<string, string>, array{version: string, target: string}}>
     */
    public static function headerVersions(): iterable
    {
        yield 'copy before migration' => [
            ['reason' => 'pre-update', 'version' => '0.22.2', 'target' => '0.23.0'],
            ['version' => '0.22.2', 'target' => '0.23.0'],
        ];
        yield 'copy written before #46: version was the target' => [
            ['reason' => 'pre-update', 'version' => '0.23.0'],
            ['version' => '', 'target' => '0.23.0'],
        ];
        yield 'copy of unknown data version' => [
            ['reason' => 'pre-update', 'version' => '', 'target' => '0.23.0'],
            ['version' => '', 'target' => '0.23.0'],
        ];
        yield 'uninstall' => [
            ['reason' => 'uninstall', 'version' => '0.22.2'],
            ['version' => '0.22.2', 'target' => ''],
        ];
        yield 'target ignored outside a migration' => [
            ['reason' => 'manual', 'version' => '0.22.2', 'target' => '9.9.9'],
            ['version' => '0.22.2', 'target' => ''],
        ];
    }

    /**
     * @param array<string, string> $header
     * @param array{version: string, target: string} $expected
     */
    #[DataProvider('headerVersions')]
    public function testVersionsShownForAHeader(array $header, array $expected): void
    {
        $this->assertSame($expected, Backup::versions($header));
    }

    public function testNotSecretColumnsMustBelongToADeclaredTable(): void
    {
        $tables = ['glpi_plugin_dockerinventory_items'];
        $columns = ['glpi_plugin_dockerinventory_items.token_last_used'];
        $backup = new Backup('dockerinventory', '1.2.0', $tables, [], [], '/b', 'key', $columns);
        $this->assertSame($columns, $backup->notSecretColumns);
        $this->assertSame([], self::backup($tables)->notSecretColumns);

        foreach (
            [
                'core table'         => 'glpi_users.password',
                'undeclared table'   => 'glpi_plugin_dockerinventory_other.token',
                'no table'           => 'token_last_used',
                'other plugin table' => 'glpi_plugin_otherplugin_items.token',
            ] as $case => $column
        ) {
            try {
                new Backup('dockerinventory', '1.2.0', $tables, [], [], '/b', 'key', [$column]);
                $this->fail("Column accepted: $case");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testExportedColumns(): void
    {
        $table = 'glpi_plugin_dockerinventory_items';
        $kept = [$table . '.token_last_used', $table . '.api_key'];

        $this->assertTrue(Backup::isExportedColumn($table, 'name', []));
        // Secret name: dropped unless encrypted (api_key) or declared without secret (token_last_used).
        $this->assertFalse(Backup::isExportedColumn($table, 'password', $kept));
        $this->assertFalse(Backup::isExportedColumn($table, 'tokens', $kept));
        $this->assertTrue(Backup::isExportedColumn($table, 'token_last_used', $kept));
        $this->assertTrue(Backup::isExportedColumn($table, 'api_key', $kept));
        // Declared for another table: no effect here.
        $this->assertFalse(Backup::isExportedColumn('glpi_plugin_dockerinventory_logs', 'token_last_used', $kept));
    }

    public function testDataVersionContextIsReserved(): void
    {
        $this->assertSame('plugin:dockerinventory:backup', Backup::dataVersionContext('dockerinventory'));

        $this->expectException(\InvalidArgumentException::class);
        self::backup([], ['plugin:dockerinventory', 'plugin:dockerinventory:backup']);
    }

    public function testDeclaredNotSecretColumnsHaveTheExpectedForm(): void
    {
        foreach (Backup::NOT_SECRET_COLUMNS as $column) {
            $this->assertMatchesRegularExpression('/^glpi_plugin_dockerinventory_[a-z0-9_]+\.[a-z0-9_]+$/', $column);
            $this->assertContains(strstr($column, '.', true), Backup::TABLES);
        }
        $this->assertIsArray(Backup::NOT_SECRET_COLUMNS);
    }

    public function testOnlyTheExpectedTableCanBeCreated(): void
    {
        $table = 'glpi_plugin_dockerinventory_items';

        $this->assertTrue(Backup::isCreateTableStatement("CREATE TABLE `$table` (\n  `id` int unsigned)", $table));
        $this->assertFalse(Backup::isCreateTableStatement('CREATE TABLE `glpi_users` (`id` int)', $table));
        $this->assertFalse(Backup::isCreateTableStatement("DROP TABLE `$table`", $table));
        $this->assertFalse(Backup::isCreateTableStatement("CREATE TABLE `{$table}_x` (`id` int)", $table));
        $this->assertFalse(Backup::isCreateTableStatement(" CREATE TABLE `$table` (`id` int)", $table));
    }
}

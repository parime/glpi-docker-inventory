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
use GlpiPlugin\Dockerinventory\Install\ConnectionNotification;
use GlpiPlugin\Dockerinventory\NotificationTargetConnection;
use GlpiPlugin\Dockerinventory\ReadFailure;
use GlpiPlugin\Dockerinventory\Traefik\TraefikClient;
use GlpiPlugin\Dockerinventory\Traefik\TraefikException;
use GlpiPlugin\Dockerinventory\Traefik\TraefikReader;
use Notification;
use NotificationTemplate;
use PHPUnit\Framework\TestCase;
use QueuedNotification;

/**
 * Premier échec de lecture d'une connexion : un message par panne, réarmé par une lecture réussie, et
 * seulement pour qui peut ouvrir la connexion. Les messages sont comptés dans la file d'attente de GLPI ;
 * rien n'est envoyé.
 */
final class ReadFailureTest extends TestCase
{
    private const NOW = '2026-05-04 10:00:00';

    /** @var array<string, mixed> */
    private array $config = [];

    protected function setUp(): void
    {
        global $CFG_GLPI, $DB;

        $DB->beginTransaction();
        foreach (['use_notifications', 'notifications_mailing'] as $key) {
            $this->config[$key] = $CFG_GLPI[$key] ?? 0;
            $CFG_GLPI[$key] = 1;
        }
        \Session::changeActiveEntities(0, true);
        (new \UserEmail())->add([
            'users_id' => \Session::getLoginUserID(), 'email' => 'admin@exemple.test', 'is_default' => 1,
        ]);
    }

    protected function tearDown(): void
    {
        global $CFG_GLPI, $DB;

        $DB->rollBack();
        foreach ($this->config as $key => $value) {
            $CFG_GLPI[$key] = $value;
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    private function connection(string $type = Connection::TYPE_TRAEFIK, bool $active = true): Connection
    {
        $connection = new Connection();
        $this->assertGreaterThan(0, $connection->add([
            'name'        => 'PHPUnit panne ' . bin2hex(random_bytes(4)),
            'type'        => $type,
            'entities_id' => 0,
            'url'         => 'https://source.exemple.test/',
            'is_active'   => (int) $active,
        ]));

        return $connection;
    }

    private static function read(Connection $connection, int $status, string $prefix = 'last_import'): void
    {
        $errors = $status === Connection::STATUS_ERROR
            ? [['endpoint' => '', 'code' => TraefikException::UNREACHABLE]]
            : [];
        ReadFailure::save((int) $connection->getID(), [
            $prefix . '_date'   => self::NOW,
            $prefix . '_status' => $status,
            $prefix . '_report' => (string) json_encode(['errors' => $errors]),
        ] + Connection::successValues($status, self::NOW));
    }

    private static function messages(Connection $connection): int
    {
        return countElementsInTable(QueuedNotification::getTable(), [
            'itemtype' => Connection::class,
            'items_id' => (int) $connection->getID(),
        ]);
    }

    public function testOneMessagePerOutage(): void
    {
        $connection = $this->connection();
        self::read($connection, Connection::STATUS_OK);
        $this->assertSame(0, self::messages($connection), 'Une lecture réussie ne prévient pas.');

        self::read($connection, Connection::STATUS_ERROR);
        $this->assertSame(1, self::messages($connection), 'Le premier échec prévient.');
        self::read($connection, Connection::STATUS_ERROR);
        self::read($connection, Connection::STATUS_ERROR);
        $this->assertSame(1, self::messages($connection), 'La même panne ne prévient qu’une fois.');

        self::read($connection, Connection::STATUS_PARTIAL);
        self::read($connection, Connection::STATUS_ERROR);
        $this->assertSame(2, self::messages($connection), 'Une nouvelle panne prévient de nouveau.');
    }

    public function testTheTwoReadsOfHarborMakeOneOutage(): void
    {
        $connection = $this->connection(Connection::TYPE_HARBOR);
        self::read($connection, Connection::STATUS_ERROR);
        self::read($connection, Connection::STATUS_ERROR, 'last_scan');
        $this->assertSame(1, self::messages($connection));
        self::read($connection, Connection::STATUS_OK);
        self::read($connection, Connection::STATUS_ERROR);
        $this->assertSame(1, self::messages($connection), 'La lecture de Harbor était toujours en échec.');
    }

    public function testAnInactiveConnectionDoesNotNotify(): void
    {
        $connection = $this->connection(active: false);
        self::read($connection, Connection::STATUS_ERROR);
        $this->assertSame(0, self::messages($connection));
    }

    /** De bout en bout : un vrai lecteur, dont la plateforme ne répond pas. */
    public function testAReaderNotifiesThroughItsReport(): void
    {
        $connection = $this->connection();
        $other = $this->connection();
        $reader = new TraefikReader(static fn (Connection $c): TraefikClient => throw new TraefikException(
            TraefikException::UNREACHABLE
        ));
        $reader->read($connection);
        $reader->read($connection);

        $this->assertSame(1, self::messages($connection));
        $this->assertSame(0, self::messages($other), 'Une autre connexion n’est pas concernée.');
        $this->assertSame(Connection::STATUS_ERROR, (int) $connection->fields['last_import_status']);
    }

    public function testMessageGivesTheReasonButNoAddress(): void
    {
        $connection = $this->connection();
        self::read($connection, Connection::STATUS_ERROR);
        $this->assertTrue($connection->getFromDB((int) $connection->getID()));

        $target = new NotificationTargetConnection(0, ReadFailure::EVENT, $connection);
        $this->assertArrayHasKey(ReadFailure::EVENT, $target->getEvents());
        $target->addDataForTemplate(ReadFailure::EVENT);
        $data = $target->data;
        $this->assertSame($connection->fields['name'], $data['##connection.name##']);
        $this->assertSame(
            Connection::errorLabels()[TraefikException::UNREACHABLE],
            $data['##connection.reason##']
        );
        $this->assertSame(\Html::convDateTime(self::NOW), $data['##connection.date##']);
        // Jamais lue : dit en toutes lettres.
        $this->assertMatchesRegularExpression('/\pL/u', $data['##connection.success##']);
        $this->assertStringEndsWith('?id=' . $connection->getID(), $data['##connection.url##']);
        $this->assertNotSame('', $data['##lang.connection.reason##']);
        $this->assertStringNotContainsString('source.exemple.test', implode(' ', array_map('strval', $data)));
    }

    public function testOnlyAdministratorsOfTheEntityReceiveIt(): void
    {
        global $DB;

        $connection = $this->connection();
        $this->assertTrue(ReadFailure::canReceive((int) \Session::getLoginUserID(), $connection));
        $this->assertFalse(ReadFailure::canReceive(0, $connection));

        $target = new NotificationTargetConnection(0, ReadFailure::EVENT, $connection);
        $this->assertFalse($target->validateSendTo(ReadFailure::EVENT, ['email' => 'x@exemple.test'], true));

        // Un compte sans le droit « Configuration » en modification ne reçoit rien.
        $userId = (int) (new \User())->add(['name' => 'phpunit-panne-' . bin2hex(random_bytes(4))]);
        $DB->delete('glpi_profiles_users', ['users_id' => $userId]);
        $this->assertFalse(ReadFailure::canReceive($userId, $connection));
        $profileId = (int) (new \Profile())->add(['name' => 'PHPUnit panne', 'interface' => 'central']);
        (new \Profile_User())->add([
            'users_id' => $userId, 'profiles_id' => $profileId, 'entities_id' => 0, 'is_recursive' => 1,
        ]);
        \ProfileRight::updateProfileRights($profileId, ['config' => READ]);
        $this->assertFalse(ReadFailure::canReceive($userId, $connection));
        \ProfileRight::updateProfileRights($profileId, ['config' => READ | UPDATE]);
        $this->assertTrue(ReadFailure::canReceive($userId, $connection));
    }

    public function testNotificationIsInstalledOnceAndRemoved(): void
    {
        $where = ['itemtype' => Connection::class, 'event' => ReadFailure::EVENT];
        ConnectionNotification::install();
        $this->assertSame(1, countElementsInTable(Notification::getTable(), $where));
        $this->assertSame(1, countElementsInTable(NotificationTemplate::getTable(), [
            'itemtype' => Connection::class, 'name' => ConnectionNotification::NAME,
        ]));
        $content = ConnectionNotification::content();
        foreach (['content_text', 'content_html'] as $part) {
            $this->assertStringContainsString('##connection.reason##', $content[$part]);
            $this->assertStringContainsString('##lang.connection.reason##', $content[$part]);
            $this->assertStringNotContainsString('{{', $content[$part]);
        }

        ConnectionNotification::uninstall();
        $this->assertSame(0, countElementsInTable(Notification::getTable(), $where));
        $this->assertSame(0, countElementsInTable(NotificationTemplate::getTable(), [
            'itemtype' => Connection::class,
        ]));
    }
}

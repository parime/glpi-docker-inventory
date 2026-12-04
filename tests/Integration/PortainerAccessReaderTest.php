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

use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessMapper as Mapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessReader;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\PortainerAccess;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use PHPUnit\Framework\TestCase;
use User;
use UserEmail;

/**
 * Revue des accès Portainer (#81) : lecture sur le faux Portainer (GET seulement), lignes
 * enregistrées et remplacées, jeton sans droits (dit dans l'écran, revue précédente gardée), revue
 * par entité, rapprochement des utilisateurs GLPI (désactivés signalés), API de lecture pour GRC.
 */
final class PortainerAccessReaderTest extends TestCase
{
    private const KEY = 'jeton-fictif';

    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    private int $connectionA = 0;

    private int $connectionB = 0;

    /** @var list<int> */
    private array $users = [];

    private string $savedTime = '';

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->savedTime = (string) ($_SESSION['glpi_currenttime'] ?? '');
        // Date fixe : les jetons du jeu fictif sont datés (90 jours sans usage = inactif).
        $_SESSION['glpi_currenttime'] = '2026-06-01 12:00:00';
        $entity = new \Entity();
        $this->entityA = (int) $entity->add(['name' => 'PHPUnit Portainer A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) $entity->add(['name' => 'PHPUnit Portainer B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        foreach (['A' => $this->entityA, 'B' => $this->entityB] as $letter => $entity) {
            $id = (int) (new Connection())->add([
                'name'        => 'Portainer revue ' . $letter . ' ' . $this->suffix,
                'type'        => Connection::TYPE_PORTAINER,
                'entities_id' => $entity,
                'url'         => 'https://portainer-' . strtolower($letter) . '.exemple.test',
                'api_key'     => self::KEY,
            ]);
            $this->assertGreaterThan(0, $id);
            if ($letter === 'A') {
                $this->connectionA = $id;
            } else {
                $this->connectionB = $id;
            }
        }
        // Noms Portainer suffixés (instance de test partagée) : jane.durand est un utilisateur GLPI
        // actif, stagiaire est désactivé (parti), glpi-lecture est rapproché par son adresse de
        // courriel ; les autres n'existent pas dans GLPI.
        $this->users[] = $this->user($this->named('jane.durand'), 1);
        $this->users[] = $this->user($this->named('stagiaire'), 0);
        $mail = $this->user('lecture-' . $this->suffix, 1);
        $this->users[] = $mail;
        (new UserEmail())->add(['users_id' => $mail, 'email' => $this->named('glpi-lecture'), 'is_default' => 1]);
    }

    protected function tearDown(): void
    {
        foreach ([$this->connectionA, $this->connectionB] as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        foreach ($this->users as $id) {
            (new User())->delete(['id' => $id], true);
        }
        foreach ([$this->entityA, $this->entityB] as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
        $_SESSION['glpi_currenttime'] = $this->savedTime;
        \Session::changeActiveEntities(0, true);
    }

    /**
     * Nom Portainer suffixé ; glpi-lecture prend la forme d'une adresse de courriel (rapprochée
     * par l'adresse du compte GLPI, que GLPI n'enregistre que valide).
     */
    private function named(string $username): string
    {
        $named = $username . '-' . $this->suffix;

        return $username === 'glpi-lecture' ? $named . '@exemple.test' : $named;
    }

    /**
     * Jeu de données du faux Portainer, noms d'utilisateurs suffixés.
     *
     * @return array<string, mixed>
     */
    private function fixture(): array
    {
        $fixture = PortainerFixture::load();
        foreach ($fixture['access']['users'] as $i => $user) {
            $fixture['access']['users'][$i]['Username'] = $this->named((string) $user['Username']);
        }

        return $fixture;
    }

    /**
     * Utilisateurs par nom Portainer sans suffixe.
     *
     * @param list<array<string, mixed>> $users
     * @return array<string, array<string, mixed>>
     */
    private function byName(array $users): array
    {
        $byName = [];
        foreach ($users as $user) {
            $name = str_replace(['-' . $this->suffix, '@exemple.test'], '', (string) $user['username']);
            $byName[$name] = $user;
        }

        return $byName;
    }

    private function user(string $name, int $active): int
    {
        $id = (int) (new User())->add(['name' => $name, 'realname' => 'Fictif', 'is_active' => $active]);
        $this->assertGreaterThan(0, $id);

        return $id;
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    /**
     * @param array<string, int> $fail Code HTTP par chemin.
     * @param list<string> $log Chemins demandés, remplis par la lecture.
     * @param array<string, mixed>|null $fixture
     */
    private function reader(
        array $fail = [],
        ?array $fixture = null,
        array &$log = [],
        bool $standard = false
    ): PortainerAccessReader {
        $fixture ??= $this->fixture();
        $log = [];
        $transport = static function (string $url) use ($fixture, $fail, &$log, $standard): string {
            $path = (string) parse_url($url, PHP_URL_PATH);
            $log[] = $path;
            if (isset($fail[$path])) {
                throw new \RuntimeException('HTTP ' . $fail[$path] . ' returned for "' . $path . '".');
            }

            return PortainerFixture::respond($fixture, $path, $standard);
        };

        return new PortainerAccessReader(static fn (Connection $c): PortainerClient => new PortainerClient(
            (string) $c->fields['url'],
            self::KEY,
            $transport
        ));
    }

    public function testReadStoresUsersThenReplacesThem(): void
    {
        global $DB;

        $log = [];
        $report = $this->reader([], null, $log)->read($this->connection($this->connectionA));
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame(PortainerAccessReader::TOKEN_ADMIN, $report['token_role']);
        $this->assertSame(Mapper::AUTH_LDAP, $report['auth_method']);
        $this->assertSame(
            ['users' => 6, 'admins' => 2, 'local' => 1, 'idle_tokens' => 1, 'findings' => 4],
            $report['counts']
        );
        // Uniquement des lectures connues ; jamais les jetons de l'autre administrateur (Id 1).
        $this->assertSame([
            '/api/settings/public', '/api/users/me', '/api/users', '/api/teams', '/api/team_memberships',
            '/api/endpoint_groups', '/api/endpoints',
            '/api/users/2/tokens', '/api/users/3/tokens', '/api/users/4/tokens', '/api/users/5/tokens',
            '/api/users/6/tokens',
        ], $log);

        $where = ['plugin_dockerinventory_connections_id' => $this->connectionA];
        $this->assertSame(6, countElementsInTable(PortainerAccess::TABLE, $where));
        $row = $DB->request([
            'FROM'  => PortainerAccess::TABLE,
            'WHERE' => $where + ['username' => $this->named('admin')],
        ])->current();
        $this->assertIsArray($row);
        $this->assertSame($this->entityA, (int) $row['entities_id']);
        $this->assertSame(Mapper::ADMIN . ',' . Mapper::LOCAL_FALLBACK, $row['findings']);
        $this->assertSame(Mapper::TOKENS_UNKNOWN, (int) $row['tokens']);
        $connection = $this->connection($this->connectionA);
        $this->assertSame(Connection::STATUS_OK, (int) $connection->fields['last_rbac_status']);
        $this->assertStringContainsString('6', Connection::portainerAccessMessage($report));
        $this->assertSame([], PortainerAccessReader::forbidden($report));

        // Seconde lecture, un utilisateur en moins : lignes remplacées.
        $fixture = $this->fixture();
        $fixture['access']['users'] = array_values(array_filter(
            $fixture['access']['users'],
            fn (array $u): bool => $u['Username'] !== $this->named('stagiaire')
        ));
        $report = $this->reader([], $fixture)->read($connection);
        $this->assertSame(5, $report['counts']['users']);
        $this->assertSame(5, countElementsInTable(PortainerAccess::TABLE, $where));
    }

    public function testTokenWithoutRightsIsSaidAndPreviousReviewIsKept(): void
    {
        $connection = $this->connection($this->connectionA);
        $this->reader()->read($connection);
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionA];

        // Jeton d'un utilisateur standard : liste des utilisateurs refusée (403).
        $log = [];
        $report = $this->reader([], null, $log, true)->read($connection);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(PortainerAccessReader::TOKEN_STANDARD, $report['token_role']);
        $this->assertSame(['users'], PortainerAccessReader::forbidden($report));
        $this->assertNotContains('/api/teams', $log);
        $this->assertSame(6, countElementsInTable(PortainerAccess::TABLE, $where));
        $this->assertStringContainsString('403', Connection::portainerAccessMessage($report));
        $rows = array_values(array_filter(
            PortainerAccess::connectionRows(),
            fn (array $c): bool => $c['id'] === $this->connectionA
        ));
        $this->assertSame(['users'], $rows[0]['forbidden']);
        $this->assertSame(PortainerAccessReader::TOKEN_STANDARD, $rows[0]['token_role']);

        // Équipes et appartenances refusées : avertissement, la revue est faite sans elles.
        $report = $this->reader(['/api/team_memberships' => 403])->read($connection);
        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame(['team_memberships'], PortainerAccessReader::forbidden($report));

        // Environnements en erreur : partiel ; serveur injoignable : échec sans rien toucher.
        $report = $this->reader(['/api/endpoints' => 500])->read($connection);
        $this->assertSame(Connection::STATUS_PARTIAL, $report['status']);
        $this->assertSame(PortainerException::UNREACHABLE, $report['errors'][0]['code']);
        $report = $this->reader(['/api/settings/public' => 401])->read($connection);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(PortainerException::UNAUTHORIZED, $report['errors'][0]['code']);
        $this->assertSame(6, countElementsInTable(PortainerAccess::TABLE, $where));
    }

    public function testOverviewFollowsTheActiveEntityAndMatchesGlpiUsers(): void
    {
        $this->reader()->read($this->connection($this->connectionA));
        $this->reader()->read($this->connection($this->connectionB));

        \Session::changeActiveEntities($this->entityA, false);
        $data = PortainerAccess::overview(AccessReview::FILTER_ALL);
        $this->assertSame(1, $data['counts']['connections']);
        $this->assertSame(6, $data['counts']['users']);
        $this->assertSame(2, $data['counts']['admins']);
        $this->assertSame(1, $data['counts']['disabled']);
        $this->assertSame(3, $data['counts']['unmatched']);
        foreach ($data['users'] as $user) {
            $this->assertSame($this->entityA, $user['entities_id']);
        }
        $byName = $this->byName($data['users']);
        // stagiaire : compte GLPI désactivé, en tête (critique).
        $this->assertSame($this->named('stagiaire'), $data['users'][0]['username']);
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $byName['stagiaire']['severity']);
        $this->assertSame(Mapper::GLPI_DISABLED, $byName['stagiaire']['findings'][0]);
        $this->assertFalse($byName['stagiaire']['glpi_user']['active']);
        $this->assertSame([Mapper::ADMIN], $byName['jane.durand']['findings']);
        $this->assertTrue($byName['jane.durand']['glpi_user']['active']);
        // Rapprochement par adresse de courriel.
        $this->assertSame($this->users[2], $byName['glpi-lecture']['glpi_user']['id']);
        $this->assertSame([], $byName['glpi-lecture']['findings']);
        $this->assertSame([Mapper::NO_GLPI_USER], $byName['chef-ops']['findings']);
        $this->assertSame('Portainer revue A ' . $this->suffix, $byName['admin']['server']);

        // À revoir : les comptes sans écart sont cachés ; filtre par gravité.
        $names = array_keys($this->byName(PortainerAccess::overview()['users']));
        $this->assertNotContains('glpi-lecture', $names);
        $this->assertContains('chef-ops', $names);
        foreach (PortainerAccess::overview(RbacMapper::SEVERITY_HIGH)['users'] as $user) {
            $this->assertSame(RbacMapper::SEVERITY_HIGH, $user['severity']);
        }

        // API de lecture (GRC Manager) : comptes Portainer de l'entité active, avec leurs écarts.
        $review = Evidence::accessReview();
        $this->assertIsArray($review);
        $portainer = array_values(array_filter(
            $review['accounts'],
            static fn (array $a): bool => $a['platform'] === Evidence::PLATFORM_PORTAINER
        ));
        $this->assertCount(6, $portainer);
        foreach ($portainer as $account) {
            $this->assertSame($this->entityA, $account['entities_id']);
            if ($account['account'] === $this->named('stagiaire')) {
                $this->assertSame($this->users[1], $account['glpi_users_id']);
                $this->assertFalse($account['glpi_user_active']);
                $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $account['severity']);
            }
            if ($account['account'] === $this->named('admin')) {
                $this->assertTrue($account['privileged']);
            }
        }

        // Lecture manuelle (#118) avec le vrai client : serveur injoignable, revue gardée.
        $result = ManualRead::rbac($this->connectionA);
        $this->assertSame(ERROR, $result[1]);
        $this->assertSame(6, countElementsInTable(PortainerAccess::TABLE, [
            'plugin_dockerinventory_connections_id' => $this->connectionA,
        ]));
    }

    public function testPurgingTheConnectionRemovesItsReview(): void
    {
        $this->reader()->read($this->connection($this->connectionB));
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionB];
        $this->assertSame(6, countElementsInTable(PortainerAccess::TABLE, $where));
        $this->assertTrue((new Connection())->delete(['id' => $this->connectionB], true));
        $this->assertSame(0, countElementsInTable(PortainerAccess::TABLE, $where));
    }
}

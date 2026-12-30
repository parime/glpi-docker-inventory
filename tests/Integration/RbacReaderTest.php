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
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesImporter;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacReader;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\PortainerAccess;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\TestCase;
use User;
use UserEmail;

/**
 * Revue des droits Kubernetes (#90) : lecture sur le faux cluster, lignes enregistrées et remplacées,
 * listes refusées (dites dans l'écran), jamais de secret lu, revue par entité, rapprochement des
 * utilisateurs GLPI.
 */
final class RbacReaderTest extends TestCase
{
    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    private int $connectionA = 0;

    private int $connectionB = 0;

    private int $userId = 0;

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->entityA = (int) (new \Entity())->add(['name' => 'PHPUnit RBAC A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) (new \Entity())->add(['name' => 'PHPUnit RBAC B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        foreach (['A' => $this->entityA, 'B' => $this->entityB] as $letter => $entity) {
            $id = (int) (new Connection())->add([
                'name'        => 'Cluster RBAC ' . $letter . ' ' . $this->suffix,
                'type'        => Connection::TYPE_KUBERNETES,
                'entities_id' => $entity,
                'url'         => 'https://kubernetes-' . strtolower($letter) . '.exemple.test:6443/',
                'api_key'     => KubernetesFixture::TOKEN,
            ]);
            $this->assertGreaterThan(0, $id);
            if ($letter === 'A') {
                $this->connectionA = $id;
            } else {
                $this->connectionB = $id;
            }
        }
        // jane@exemple.test est l'adresse d'un utilisateur GLPI ; dave et bob n'existent pas.
        $this->userId = (int) (new User())->add([
            'name'        => 'jane-' . $this->suffix,
            'realname'    => 'Durand',
            'firstname'   => 'Jane',
            'entities_id' => 0,
        ]);
        $this->assertGreaterThan(0, $this->userId);
        (new UserEmail())->add(['users_id' => $this->userId, 'email' => 'jane@exemple.test', 'is_default' => 1]);
    }

    protected function tearDown(): void
    {
        foreach ([$this->connectionA, $this->connectionB] as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        (new User())->delete(['id' => $this->userId], true);
        foreach ([$this->entityA, $this->entityB] as $id) {
            (new \Entity())->delete(['id' => $id], true);
        }
        \Session::changeActiveEntities(0, true);
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    /**
     * @param array<string, int> $fail
     * @param list<string>|null $log
     * @param array<string, mixed>|null $fixture
     */
    private function reader(array $fail = [], ?array $fixture = null, ?array &$log = null): RbacReader
    {
        $fixture ??= KubernetesFixture::load();
        $transport = KubernetesFixture::transport($fixture, $fail, $log);

        return new RbacReader(static fn (Connection $c): KubernetesClient => new KubernetesClient(
            (string) $c->fields['url'],
            KubernetesFixture::TOKEN,
            '',
            $transport
        ));
    }

    public function testReadStoresBindingsAndAccountsThenReplacesThem(): void
    {
        global $DB;

        $log = [];
        $report = $this->reader([], null, $log)->read($this->connection($this->connectionA));
        $this->assertSame(Connection::STATUS_OK, $report['status']);
        $this->assertSame([], $report['errors']);
        $this->assertSame([], $report['warnings']);
        $this->assertSame(17, $report['counts']['bindings']);
        $this->assertSame(2, $report['counts']['defaults']);
        // ci-robot-admin, ci-robot-full (règle * sur * : vaut cluster-admin) et ancien-robot.
        $this->assertSame(3, $report['counts']['cluster_admin_accounts']);
        $this->assertSame(1, $report['counts']['unknown_subjects']);
        $this->assertSame(2, $report['counts']['long_lived_tokens']);
        // Cinq listes, chacune une seule requête (pages de 500) ; jamais les secrets, ni /version.
        $this->assertSame(array_map(
            static fn (string $list): string => KubernetesClient::RBAC_RESOURCES[$list],
            RbacReader::LISTS
        ), $log);
        $this->assertSame(5, $report['requests']);
        $this->assertNotContains('/version', $log);
        $this->assertNotContains('/api/v1/pods', $log);

        $where = ['plugin_dockerinventory_connections_id' => $this->connectionA];
        $this->assertSame(17, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
        $this->assertGreaterThanOrEqual(6, countElementsInTable(AccessReview::ACCOUNTS_TABLE, $where));
        $row = $DB->request(['FROM' => AccessReview::BINDINGS_TABLE, 'WHERE' => $where + [
            'binding_name' => 'ci-robot-admin',
        ]])->current();
        $this->assertIsArray($row);
        $this->assertSame($this->entityA, (int) $row['entities_id']);
        $this->assertSame(RbacMapper::SA_CLUSTER_ADMIN, $row['findings']);
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $row['severity']);
        $connection = $this->connection($this->connectionA);
        $this->assertNotEmpty($connection->fields['last_rbac_date']);
        $this->assertSame(Connection::STATUS_OK, (int) $connection->fields['last_rbac_status']);
        $message = Connection::rbacMessage($report);
        $this->assertStringContainsString('17', $message);
        $this->assertSame([], RbacReader::forbidden($report));

        // Seconde lecture, cluster réduit : les lignes sont remplacées, pas accumulées.
        $fixture = KubernetesFixture::load();
        $fixture['clusterrolebindings'] = array_values(array_filter(
            $fixture['clusterrolebindings'],
            static fn (array $b): bool => $b['metadata']['name'] !== 'ci-robot-admin'
        ));
        $report = $this->reader([], $fixture)->read($connection);
        $this->assertSame(16, $report['counts']['bindings']);
        $this->assertSame(16, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
        $this->assertSame(0, countElementsInTable(AccessReview::BINDINGS_TABLE, $where + [
            'binding_name' => 'ci-robot-admin',
        ]));
    }

    public function testForbiddenListsAreWarningsAndPreviousReviewIsKept(): void
    {
        $connection = $this->connection($this->connectionA);
        $this->reader()->read($connection);
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionA];
        $this->assertSame(17, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));

        // Rôles et comptes refusés : avertissement, niveaux inconnus, listes nommées pour l'écran.
        $report = $this->reader(['clusterroles' => 403, 'roles' => 403, 'serviceaccounts' => 403])->read($connection);
        $this->assertSame(Connection::STATUS_WARNING, $report['status']);
        $this->assertSame(
            ['clusterroles', 'roles', 'serviceaccounts'],
            array_column($report['warnings'], 'endpoint')
        );
        $this->assertSame(KubernetesImporter::WARNING_FORBIDDEN, $report['warnings'][0]['code']);
        $this->assertSame(['clusterroles', 'roles', 'serviceaccounts'], RbacReader::forbidden($report));
        $this->assertSame(0, $report['counts']['long_lived_tokens']);
        $this->assertStringContainsString('403', Connection::rbacMessage($report));

        // Les deux listes de liaisons refusées : échec, la revue précédente reste en place.
        $report = $this->reader(['clusterrolebindings' => 403, 'rolebindings' => 403])->read($connection);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame(17, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
        $this->assertStringContainsString('403', Connection::rbacMessage($report));
        $this->assertSame(['clusterrolebindings', 'rolebindings'], RbacReader::forbidden($report));
        // L'écran le dit : listes refusées et règle à ajouter, au lieu d'un simple échec.
        $clusters = AccessReview::clusterRows();
        $row = array_values(array_filter($clusters, fn (array $c): bool => $c['id'] === $this->connectionA))[0];
        $this->assertSame(['clusterrolebindings', 'rolebindings'], $row['forbidden']);

        // Erreur serveur sur une liste : partiel ; limite de requêtes : plus aucun appel ensuite.
        $report = $this->reader(['serviceaccounts' => 500])->read($connection);
        $this->assertSame(Connection::STATUS_PARTIAL, $report['status']);
        $this->assertSame(KubernetesException::SERVER_ERROR, $report['errors'][0]['code']);
        $log = [];
        $report = $this->reader(['clusterroles' => 429], null, $log)->read($connection);
        $this->assertSame(Connection::STATUS_ERROR, $report['status']);
        $this->assertSame([KubernetesClient::RBAC_RESOURCES['clusterroles']], $log);
        $this->assertSame(17, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
    }

    public function testOverviewFollowsTheActiveEntityAndMatchesGlpiUsers(): void
    {
        $this->reader()->read($this->connection($this->connectionA));
        $this->reader()->read($this->connection($this->connectionB));

        // Toutes les entités : deux clusters.
        $data = AccessReview::overview();
        // (au moins : une instance de test peut avoir d'autres clusters)
        $this->assertGreaterThanOrEqual(2, $data['counts']['clusters']);
        $this->assertGreaterThanOrEqual(34, $data['counts']['bindings']);

        // Entité A seule : un cluster, liaisons à revoir seulement, utilisateurs rapprochés.
        \Session::changeActiveEntities($this->entityA, false);
        $data = AccessReview::overview();
        $this->assertSame(1, $data['counts']['clusters']);
        $this->assertSame(1, $data['counts']['clusters_read']);
        $this->assertSame(17, $data['counts']['bindings']);
        $this->assertSame(2, $data['counts']['defaults']);
        $this->assertSame(3, $data['counts']['cluster_admin_accounts']);
        $this->assertSame(1, $data['counts']['unknown_subjects']);
        $this->assertSame(2, $data['counts']['long_lived_tokens']);
        $this->assertSame(3, $data['counts']['users']);
        $this->assertSame(2, $data['counts']['users_unmatched']);
        $this->assertGreaterThanOrEqual(1, $data['counts'][RbacMapper::SEVERITY_CRITICAL]);
        $names = array_column($data['bindings'], 'binding_name');
        // Par défaut : ni liaisons par défaut de Kubernetes, ni rôle limité sans écart.
        $this->assertNotContains('cluster-admin', $names);
        $this->assertNotContains('system:basic-user', $names);
        $this->assertNotContains('config-lecture-robot', $names);
        $this->assertContains('ci-robot-admin', $names);
        $this->assertContains('read-secrets-global', $names);
        // Du plus grave au moins grave.
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $data['bindings'][0]['severity']);
        $this->assertSame('Cluster RBAC A ' . $this->suffix, $data['bindings'][0]['cluster']);
        foreach ($data['bindings'] as $binding) {
            $this->assertSame($this->entityA, $binding['entities_id']);
            if ($binding['subject_name'] === 'jane@exemple.test') {
                $this->assertIsArray($binding['glpi_user']);
                $this->assertSame($this->userId, $binding['glpi_user']['id']);
                $this->assertStringContainsString('Durand', $binding['glpi_user']['name']);
            } elseif ($binding['subject_kind'] === RbacMapper::SUBJECT_USER) {
                $this->assertNull($binding['glpi_user']);
            }
        }
        $accounts = array_map(static fn (array $a): string => $a['name'], $data['accounts']);
        $this->assertContains('ci-robot', $accounts);
        // Seul le compte « default » lié à un rôle (boutique) est à revoir.
        $defaults = array_values(array_filter(
            $data['accounts'],
            static fn (array $a): bool => $a['name'] === 'default'
        ));
        $this->assertCount(1, $defaults);
        $this->assertSame('boutique', $defaults[0]['namespace']);
        $this->assertSame([RbacMapper::DEFAULT_ACCOUNT], $defaults[0]['findings']);

        // Filtres : tout (liaisons par défaut comprises), une gravité.
        $this->assertSame(17, count(AccessReview::overview(AccessReview::FILTER_ALL)['bindings']));
        $critical = AccessReview::overview(RbacMapper::SEVERITY_CRITICAL);
        foreach (array_merge($critical['bindings'], $critical['accounts']) as $row) {
            $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $row['severity']);
        }
        $this->assertSame('', AccessReview::filter('inconnu'));
        $this->assertSame(RbacMapper::SEVERITY_HIGH, AccessReview::filter('high'));

        // Lecture manuelle (#118) avec le vrai client : serveur injoignable (exemple.test), message
        // d'erreur, et la revue précédente reste en place.
        $result = ManualRead::rbac($this->connectionA);
        $this->assertSame(ERROR, $result[1]);
        $this->assertSame(17, countElementsInTable(AccessReview::BINDINGS_TABLE, [
            'plugin_dockerinventory_connections_id' => $this->connectionA,
        ]));
    }

    public function testUserLinksFollowTheUserRight(): void
    {
        $name = 'jane@exemple.test';
        $shown = AccessReview::glpiUsers([$name])[$name];
        $this->assertSame(User::getFormURLWithID($this->userId), $shown['url']);
        $this->assertSame($shown['url'], PortainerAccess::glpiUsers([$name])[$name]['url']);

        $right = $_SESSION['glpiactiveprofile']['user'];
        $_SESSION['glpiactiveprofile']['user'] = 0;
        try {
            $bindings = AccessReview::glpiUsers([$name])[$name];
            $portainer = PortainerAccess::glpiUsers([$name])[$name];
        } finally {
            $_SESSION['glpiactiveprofile']['user'] = $right;
        }
        // Le rapprochement reste affiché, sans lien.
        $this->assertSame('', $bindings['url']);
        $this->assertSame('', $portainer['url']);
        $this->assertSame($shown['name'], $bindings['name']);
    }

    public function testPurgingTheConnectionRemovesItsReview(): void
    {
        $this->reader()->read($this->connection($this->connectionB));
        $where = ['plugin_dockerinventory_connections_id' => $this->connectionB];
        $this->assertGreaterThan(0, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
        $this->assertTrue((new Connection())->delete(['id' => $this->connectionB], true));
        $this->assertSame(0, countElementsInTable(AccessReview::BINDINGS_TABLE, $where));
        $this->assertSame(0, countElementsInTable(AccessReview::ACCOUNTS_TABLE, $where));
    }
}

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

use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\Tests\KubernetesFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Revue des droits (#90) sur le jeu de données du faux Kubernetes : objets RBAC aux formes de la
 * documentation officielle (pod-reader, read-pods, secret-reader, read-secrets-global, build-robot...).
 */
final class RbacMapperTest extends TestCase
{
    /**
     * @param list<string> $without Listes non lues.
     * @return array<string, mixed>
     */
    private static function review(array $without = []): array
    {
        $fixture = KubernetesFixture::load();
        $lists = [];
        foreach (['clusterroles', 'roles', 'clusterrolebindings', 'rolebindings', 'serviceaccounts'] as $key) {
            $lists[$key] = in_array($key, $without, true) ? null : $fixture[$key];
        }

        return RbacMapper::evaluate($lists);
    }

    /**
     * @param array<string, mixed> $review
     * @return array<string, mixed>
     */
    private static function binding(array $review, string $name, string $subject): array
    {
        foreach ($review['bindings'] as $binding) {
            if ($binding['binding_name'] === $name && $binding['subject_name'] === $subject) {
                return $binding;
            }
        }
        self::fail("liaison $name / $subject absente");
    }

    /**
     * @param array<string, mixed> $review
     * @return array<string, mixed>|null
     */
    private static function account(array $review, string $namespace, string $name): ?array
    {
        foreach ($review['service_accounts'] as $account) {
            if ($account['namespace'] === $namespace && $account['name'] === $name) {
                return $account;
            }
        }

        return null;
    }

    /**
     * @return iterable<string, array{array<mixed>, list<string>, string}>
     */
    public static function rules(): iterable
    {
        yield 'cluster-admin (* sur * partout)' => [
            [['apiGroups' => ['*'], 'resources' => ['*'], 'verbs' => ['*']]],
            [
                RbacMapper::POWER_ALL, RbacMapper::POWER_SECRETS, RbacMapper::POWER_EXEC,
                RbacMapper::POWER_WORKLOADS, RbacMapper::POWER_ESCALATE,
            ],
            RbacMapper::LEVEL_CLUSTER_ADMIN,
        ];
        yield 'joker sur un groupe' => [
            [['apiGroups' => ['exemple.test'], 'resources' => ['*'], 'verbs' => ['*']]],
            [RbacMapper::POWER_WILDCARD, RbacMapper::POWER_WORKLOADS, RbacMapper::POWER_ESCALATE],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'lecture des secrets' => [
            [['apiGroups' => [''], 'resources' => ['secrets'], 'verbs' => ['get', 'watch', 'list']]],
            [RbacMapper::POWER_SECRETS],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'un seul secret nommé, sans list' => [
            [['apiGroups' => [''], 'resources' => ['secrets'], 'verbs' => ['get'], 'resourceNames' => ['tls']]],
            [],
            RbacMapper::LEVEL_LIMITED,
        ];
        yield 'exec dans les pods' => [
            [['apiGroups' => [''], 'resources' => ['pods/exec'], 'verbs' => ['create']]],
            [RbacMapper::POWER_EXEC],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'création de déploiements' => [
            [['apiGroups' => ['apps'], 'resources' => ['deployments'], 'verbs' => ['create', 'get']]],
            [RbacMapper::POWER_WORKLOADS],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'escalade par bind' => [
            [['apiGroups' => ['rbac.authorization.k8s.io'], 'resources' => ['clusterroles'], 'verbs' => ['bind']]],
            [RbacMapper::POWER_ESCALATE],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'escalade par escalate' => [
            [['apiGroups' => ['rbac.authorization.k8s.io'], 'resources' => ['roles'], 'verbs' => ['escalate']]],
            [RbacMapper::POWER_ESCALATE],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'usurpation par impersonate' => [
            [['apiGroups' => [''], 'resources' => ['users', 'groups', 'serviceaccounts'], 'verbs' => ['impersonate']]],
            [RbacMapper::POWER_ESCALATE],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'écriture des liaisons' => [
            [['apiGroups' => ['rbac.authorization.k8s.io'], 'resources' => ['rolebindings'], 'verbs' => ['create']]],
            [RbacMapper::POWER_ESCALATE],
            RbacMapper::LEVEL_PRIVILEGED,
        ];
        yield 'pod-reader (exemple officiel)' => [
            [['apiGroups' => [''], 'resources' => ['pods'], 'verbs' => ['get', 'watch', 'list']]],
            [],
            RbacMapper::LEVEL_LIMITED,
        ];
        yield 'règle illisible ignorée' => [
            [['apiGroups' => 'core', 'resources' => null, 'verbs' => ['*']], 'texte'],
            [],
            RbacMapper::LEVEL_LIMITED,
        ];
    }

    /**
     * @param array<mixed> $rules
     * @param list<string> $powers
     */
    #[DataProvider('rules')]
    public function testPowersAndLevel(array $rules, array $powers, string $level): void
    {
        $this->assertSame($powers, RbacMapper::powers($rules));
        $this->assertSame($level, RbacMapper::level(RbacMapper::KIND_CLUSTER_ROLE, 'x', $powers));
    }

    public function testClusterAdminIsKnownByName(): void
    {
        $this->assertSame(
            RbacMapper::LEVEL_CLUSTER_ADMIN,
            RbacMapper::level(RbacMapper::KIND_CLUSTER_ROLE, 'cluster-admin', [])
        );
        $this->assertSame(RbacMapper::LEVEL_LIMITED, RbacMapper::level(RbacMapper::KIND_ROLE, 'cluster-admin', []));
    }

    public function testBindingsAndFindings(): void
    {
        $review = self::review();
        // Une ligne par sujet : ops-admins en a deux.
        $this->assertCount(17, $review['bindings']);

        // Liaisons par défaut de Kubernetes : reconnues, sans écart.
        $masters = self::binding($review, 'cluster-admin', 'system:masters');
        $this->assertTrue($masters['is_default']);
        $this->assertSame(RbacMapper::LEVEL_CLUSTER_ADMIN, $masters['role_level']);
        $this->assertSame([], $masters['findings']);
        $this->assertSame('', $masters['severity']);
        $this->assertSame([], self::binding($review, 'system:basic-user', 'system:authenticated')['findings']);

        // Compte de service cluster-admin : critique ; un second rôle « * sur * » vaut cluster-admin.
        $robot = self::binding($review, 'ci-robot-admin', 'ci-robot');
        $this->assertSame([RbacMapper::SA_CLUSTER_ADMIN], $robot['findings']);
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $robot['severity']);
        $this->assertSame(1, $robot['subject_known']);
        $full = self::binding($review, 'ci-robot-full', 'ci-robot');
        $this->assertSame(RbacMapper::LEVEL_CLUSTER_ADMIN, $full['role_level']);
        $this->assertContains(RbacMapper::POWER_ALL, $full['role_powers']);

        // Liaison orpheline vers un compte supprimé : critique et sujet inconnu.
        $orphan = self::binding($review, 'ancien-robot', 'ancien-robot');
        $this->assertSame([RbacMapper::SA_CLUSTER_ADMIN, RbacMapper::UNKNOWN_SUBJECT], $orphan['findings']);
        $this->assertSame(0, $orphan['subject_known']);
        $this->assertSame('outils', $orphan['subject_namespace']);

        // Utilisateurs cluster-admin hors défaut : haute ; le sujet User n'a pas de namespace.
        $jane = self::binding($review, 'ops-admins', 'jane@exemple.test');
        $this->assertSame([RbacMapper::USER_CLUSTER_ADMIN], $jane['findings']);
        $this->assertSame(RbacMapper::SEVERITY_HIGH, $jane['severity']);
        $this->assertSame(-1, $jane['subject_known']);
        $this->assertSame([RbacMapper::USER_CLUSTER_ADMIN], self::binding($review, 'ops-admins', 'dave')['findings']);

        // Groupe « manager » lecteur de secrets : à privilèges, listé sans écart.
        $manager = self::binding($review, 'read-secrets-global', 'manager');
        $this->assertSame(RbacMapper::LEVEL_PRIVILEGED, $manager['role_level']);
        $this->assertSame([RbacMapper::POWER_SECRETS], $manager['role_powers']);
        $this->assertSame([], $manager['findings']);

        // Tous les utilisateurs authentifiés lisent les secrets : critique.
        $broad = self::binding($review, 'tout-le-monde-lit-les-secrets', 'system:authenticated');
        $this->assertSame([RbacMapper::BROAD_SUBJECT], $broad['findings']);
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, $broad['severity']);

        // Rôle introuvable : basse.
        $ghost = self::binding($review, 'role-fantome', 'bob');
        $this->assertSame([RbacMapper::MISSING_ROLE], $ghost['findings']);
        $this->assertSame(RbacMapper::LEVEL_UNKNOWN, $ghost['role_level']);
        $this->assertSame(RbacMapper::SEVERITY_LOW, $ghost['severity']);

        // RoleBinding : rôle du namespace ; compte de service sans namespace => celui de la liaison.
        $reader = self::binding($review, 'read-pods', 'jane@exemple.test');
        $this->assertSame(RbacMapper::KIND_ROLE, $reader['role_kind']);
        $this->assertSame(RbacMapper::LEVEL_LIMITED, $reader['role_level']);
        $this->assertSame([], $reader['findings']);
        $deployer = self::binding($review, 'deployer-binding', 'deployer');
        $this->assertSame([RbacMapper::SA_PRIVILEGED], $deployer['findings']);
        $this->assertSame([RbacMapper::POWER_WORKLOADS], $deployer['role_powers']);
        $admin = self::binding($review, 'admin-ns', 'boutique-admin');
        $this->assertSame('boutique', $admin['subject_namespace']);
        $this->assertSame([RbacMapper::SA_PRIVILEGED], $admin['findings']);
        $this->assertSame(RbacMapper::SEVERITY_HIGH, $admin['severity']);

        // Compte « default » lié à un rôle, même limité : tout pod du namespace en hérite (moyenne).
        $default = self::binding($review, 'default-config', 'default');
        $this->assertSame(RbacMapper::LEVEL_LIMITED, $default['role_level']);
        $this->assertSame([RbacMapper::DEFAULT_ACCOUNT], $default['findings']);
        $this->assertSame(RbacMapper::SEVERITY_MEDIUM, $default['severity']);

        // Compte de service au rôle limité : rien à signaler.
        $this->assertSame([], self::binding($review, 'config-lecture-robot', 'config-robot')['findings']);
        $this->assertSame([], self::binding($review, 'glpi-inventaire-lecture', 'glpi-lecture')['findings']);
    }

    public function testServiceAccounts(): void
    {
        $review = self::review();
        $names = array_map(
            static fn (array $a): string => $a['namespace'] . '/' . $a['name'],
            $review['service_accounts']
        );
        // Les comptes « default » sans liaison ni jeton ne sont pas listés ; celui de boutique, lié, l'est.
        $this->assertNotContains('default/default', $names);
        $this->assertNotContains('ci/default', $names);
        $default = self::account($review, 'boutique', 'default');
        $this->assertNotNull($default);
        $this->assertTrue($default['is_default']);
        $this->assertSame([RbacMapper::DEFAULT_ACCOUNT], $default['findings']);
        $this->assertSame(RbacMapper::SEVERITY_MEDIUM, $default['severity']);

        // Compte cluster-admin avec jeton longue durée et jeton monté d'office : haute.
        $robot = self::account($review, 'ci', 'ci-robot');
        $this->assertNotNull($robot);
        $this->assertSame(RbacMapper::LEVEL_CLUSTER_ADMIN, $robot['level']);
        $this->assertSame(2, $robot['bindings']);
        $this->assertSame(1, $robot['legacy_secrets']);
        $this->assertSame([RbacMapper::LONG_LIVED_TOKEN, RbacMapper::AUTOMOUNT], $robot['findings']);
        $this->assertSame(RbacMapper::SEVERITY_HIGH, $robot['severity']);

        // Le compte du plugin lui-même : rôle limité, sans jeton référencé => listé sans écart.
        $glpi = self::account($review, 'glpi-inventaire', 'glpi-lecture');
        $this->assertNotNull($glpi);
        $this->assertSame(RbacMapper::LEVEL_LIMITED, $glpi['level']);
        $this->assertSame([], $glpi['findings']);
        $this->assertSame('', $glpi['severity']);

        // automountServiceAccountToken: false => pas d'écart de montage.
        $deployer = self::account($review, 'ci', 'deployer');
        $this->assertNotNull($deployer);
        $this->assertFalse($deployer['automount']);
        $this->assertSame([], $deployer['findings']);

        // Jeton longue durée référencé par le compte (champ secrets), sans liaison : moyenne.
        $build = self::account($review, 'default', 'build-robot');
        $this->assertNotNull($build);
        $this->assertSame(1, $build['legacy_secrets']);
        $this->assertSame(0, $build['bindings']);
        $this->assertSame([RbacMapper::LONG_LIVED_TOKEN], $build['findings']);
        $this->assertSame(RbacMapper::SEVERITY_MEDIUM, $build['severity']);

        // Compte supprimé visé par une liaison : pas de fiche de compte, l'écart est sur la liaison.
        $this->assertNull(self::account($review, 'outils', 'ancien-robot'));

        // Compte à privilèges sans réglage de montage : basse.
        $admin = self::account($review, 'boutique', 'boutique-admin');
        $this->assertNotNull($admin);
        $this->assertSame([RbacMapper::AUTOMOUNT], $admin['findings']);
        $this->assertSame(RbacMapper::SEVERITY_LOW, $admin['severity']);
    }

    public function testControllersBoundByDefaultBindingsAreNotReviewed(): void
    {
        $fixture = KubernetesFixture::load();
        $lists = [];
        foreach (['clusterroles', 'roles', 'clusterrolebindings', 'rolebindings', 'serviceaccounts'] as $key) {
            $lists[$key] = $fixture[$key];
        }
        // Comme sur k3s : contrôleur de kube-system lié par une liaison créée par Kubernetes.
        $lists['serviceaccounts'][] = ['metadata' => ['namespace' => 'kube-system', 'name' => 'job-controller']];
        $lists['clusterrolebindings'][] = [
            'metadata' => [
                'name'   => 'system:controller:job-controller',
                'labels' => [RbacMapper::BOOTSTRAP_LABEL => RbacMapper::BOOTSTRAP_VALUE],
            ],
            'roleRef'  => ['kind' => 'ClusterRole', 'name' => 'edit'],
            'subjects' => [['kind' => 'ServiceAccount', 'name' => 'job-controller', 'namespace' => 'kube-system']],
        ];
        $review = RbacMapper::evaluate($lists);
        $this->assertNull(self::account($review, 'kube-system', 'job-controller'));
        $binding = self::binding($review, 'system:controller:job-controller', 'job-controller');
        $this->assertTrue($binding['is_default']);
        $this->assertSame([], $binding['findings']);
    }

    public function testUnreadListsDeduceNothing(): void
    {
        // Sans les comptes de service : aucun sujet « inconnu », aucune fiche de compte.
        $review = self::review(['serviceaccounts']);
        $orphan = self::binding($review, 'ancien-robot', 'ancien-robot');
        $this->assertSame([RbacMapper::SA_CLUSTER_ADMIN], $orphan['findings']);
        $this->assertSame(-1, $orphan['subject_known']);
        $this->assertSame([], $review['service_accounts']);

        // Sans les rôles : niveau inconnu, sauf cluster-admin ; aucun « rôle introuvable ».
        $review = self::review(['clusterroles', 'roles']);
        $this->assertSame(RbacMapper::LEVEL_UNKNOWN, self::binding($review, 'role-fantome', 'bob')['role_level']);
        $this->assertSame([], self::binding($review, 'role-fantome', 'bob')['findings']);
        $this->assertSame(
            RbacMapper::LEVEL_CLUSTER_ADMIN,
            self::binding($review, 'ci-robot-admin', 'ci-robot')['role_level']
        );
        $manager = self::binding($review, 'read-secrets-global', 'manager');
        $this->assertSame(RbacMapper::LEVEL_UNKNOWN, $manager['role_level']);
    }

    public function testSeverities(): void
    {
        $this->assertSame('', RbacMapper::worst([]));
        $this->assertSame(
            RbacMapper::SEVERITY_CRITICAL,
            RbacMapper::worst([RbacMapper::MISSING_ROLE, RbacMapper::SA_CLUSTER_ADMIN])
        );
        $this->assertSame(RbacMapper::SEVERITY_HIGH, RbacMapper::severityOf(RbacMapper::LONG_LIVED_TOKEN . ':high'));
        $this->assertTrue(RbacMapper::isBroadGroup('system:serviceaccounts:kube-system'));
        $this->assertFalse(RbacMapper::isBroadGroup('manager'));
    }
}

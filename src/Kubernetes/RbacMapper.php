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

namespace GlpiPlugin\Dockerinventory\Kubernetes;

/**
 * Revue des droits d'un cluster Kubernetes (#90), à partir des objets RBAC lus en lecture seule :
 * ClusterRole, Role, ClusterRoleBinding, RoleBinding et ServiceAccount. Rien d'autre que ces listes :
 * ni secret, ni requête d'autorisation (SubjectAccessReview), rien n'est modifié.
 *
 * Références (documentation officielle) :
 * - RBAC, rôles par défaut, sujets : https://kubernetes.io/docs/reference/access-authn-authz/rbac/
 *   « cluster-admin : Allows super-user access to perform any action on any resource » ; « Using
 *   wildcards in resource and verb entries could result in overly permissive access » ; le rôle
 *   « view » exclut les secrets car « reading the contents of Secrets enables access to
 *   ServiceAccount credentials » ; les objets par défaut portent l'étiquette
 *   kubernetes.io/bootstrapping=rbac-defaults ;
 * - comptes de service et jetons longue durée :
 *   https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/
 *   (« using TokenRequest to obtain short-lived API access tokens is recommended instead » ; jetons
 *   longue durée référencés dans le champ `secrets` du compte, lu sans lire les secrets eux-mêmes) ;
 * - compte de service `default` : utilisé par tout pod qui n'en nomme pas d'autre
 *   (https://kubernetes.io/docs/concepts/security/service-accounts/#default-service-accounts) ;
 *   « Don't grant permissions to the default service account » (bonnes pratiques RBAC,
 *   https://kubernetes.io/docs/concepts/security/rbac-good-practices/).
 *
 * Classe sans état ni base de données : testable à l'unité sur des listes JSON.
 *
 * @phpstan-type Binding array{binding_kind: string, binding_namespace: string, binding_name: string,
 *     role_kind: string, role_name: string, role_level: string, role_powers: list<string>,
 *     subject_kind: string, subject_name: string, subject_namespace: string, is_default: bool,
 *     subject_known: int, findings: list<string>, severity: string}
 * @phpstan-type Account array{namespace: string, name: string, automount: bool|null, legacy_secrets: int,
 *     level: string, bindings: int, is_default: bool,
 *     findings: list<string>, severity: string}
 * @phpstan-type RoleInfo array{kind: string, name: string, level: string, powers: list<string>, rules: int}
 */
final class RbacMapper
{
    public const SEVERITY_CRITICAL = 'critical';
    public const SEVERITY_HIGH = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW = 'low';

    /** Du plus grave au moins grave. */
    public const SEVERITIES = [
        self::SEVERITY_CRITICAL, self::SEVERITY_HIGH, self::SEVERITY_MEDIUM, self::SEVERITY_LOW,
    ];

    /** Niveaux de privilège d'un rôle, du plus large au plus étroit. */
    public const LEVEL_CLUSTER_ADMIN = 'cluster_admin';
    public const LEVEL_PRIVILEGED = 'privileged';
    public const LEVEL_LIMITED = 'limited';
    /** Rôle introuvable, ou liste des rôles non lue : niveau inconnu. */
    public const LEVEL_UNKNOWN = 'unknown';

    public const LEVELS = [self::LEVEL_CLUSTER_ADMIN, self::LEVEL_PRIVILEGED, self::LEVEL_LIMITED, self::LEVEL_UNKNOWN];

    /** Pouvoirs relevés dans les règles d'un rôle. */
    public const POWER_ALL = 'all';
    public const POWER_WILDCARD = 'wildcard';
    public const POWER_SECRETS = 'secrets';
    public const POWER_EXEC = 'exec';
    public const POWER_WORKLOADS = 'workloads';
    public const POWER_ESCALATE = 'escalate';

    public const POWERS = [
        self::POWER_ALL, self::POWER_WILDCARD, self::POWER_SECRETS, self::POWER_EXEC, self::POWER_WORKLOADS,
        self::POWER_ESCALATE,
    ];

    /** Écarts d'une liaison. */
    public const SA_CLUSTER_ADMIN = 'sa_cluster_admin';
    public const SA_PRIVILEGED = 'sa_privileged';
    public const USER_CLUSTER_ADMIN = 'user_cluster_admin';
    public const BROAD_SUBJECT = 'broad_subject';
    public const UNKNOWN_SUBJECT = 'unknown_subject';
    public const MISSING_ROLE = 'missing_role';
    /** Droits donnés au compte de service `default` d'un namespace : à tout pod qui n'en nomme pas. */
    public const DEFAULT_ACCOUNT = 'default_account';

    /** Écarts d'un compte de service. */
    public const LONG_LIVED_TOKEN = 'long_lived_token';
    public const AUTOMOUNT = 'automount';

    public const FINDINGS = [
        self::SA_CLUSTER_ADMIN, self::SA_PRIVILEGED, self::USER_CLUSTER_ADMIN, self::BROAD_SUBJECT,
        self::UNKNOWN_SUBJECT, self::DEFAULT_ACCOUNT, self::MISSING_ROLE, self::LONG_LIVED_TOKEN,
        self::AUTOMOUNT,
    ];

    public const KIND_CLUSTER_ROLE_BINDING = 'ClusterRoleBinding';
    public const KIND_ROLE_BINDING = 'RoleBinding';
    public const KIND_CLUSTER_ROLE = 'ClusterRole';
    public const KIND_ROLE = 'Role';
    public const SUBJECT_USER = 'User';
    public const SUBJECT_GROUP = 'Group';
    public const SUBJECT_SERVICE_ACCOUNT = 'ServiceAccount';

    /** Étiquette des objets RBAC créés par Kubernetes lui-même. */
    public const BOOTSTRAP_LABEL = 'kubernetes.io/bootstrapping';
    public const BOOTSTRAP_VALUE = 'rbac-defaults';

    /** Groupe lié à cluster-admin par défaut. */
    public const GROUP_MASTERS = 'system:masters';

    /** Compte de service créé d'office dans chaque namespace. */
    public const DEFAULT_ACCOUNT_NAME = 'default';

    /** Groupes qui désignent tout le monde, ou tous les comptes de service. */
    private const BROAD_GROUPS = ['system:authenticated', 'system:unauthenticated', 'system:serviceaccounts'];

    private const READ_VERBS = ['get', 'list', 'watch'];
    private const WRITE_VERBS = ['create', 'update', 'patch', 'delete', 'deletecollection'];
    private const EXEC_RESOURCES = ['pods/exec', 'pods/attach', 'pods/portforward', 'pods/*'];
    private const WORKLOAD_RESOURCES = [
        'pods', 'deployments', 'daemonsets', 'statefulsets', 'replicasets', 'jobs', 'cronjobs',
        'replicationcontrollers',
    ];
    private const RBAC_RESOURCES = ['roles', 'clusterroles', 'rolebindings', 'clusterrolebindings'];
    private const ESCALATE_VERBS = ['bind', 'escalate', 'impersonate'];

    private const NAME_MAX = 253;

    /** @var array<string, int> Rang des niveaux (0 : le plus large). */
    private const LEVEL_RANK = [
        self::LEVEL_CLUSTER_ADMIN => 0, self::LEVEL_PRIVILEGED => 1, self::LEVEL_UNKNOWN => 2, self::LEVEL_LIMITED => 3,
    ];

    /**
     * Pouvoirs donnés par les règles d'un rôle (PolicyRule : apiGroups, resources, verbs, resourceNames).
     *
     * @param array<mixed> $rules Règles lues dans le JSON du cluster (formes non garanties).
     * @return list<string>
     */
    public static function powers(array $rules): array
    {
        $powers = [];
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $verbs = self::strings($rule['verbs'] ?? null);
            $resources = self::strings($rule['resources'] ?? null);
            $groups = self::strings($rule['apiGroups'] ?? null);
            $named = self::strings($rule['resourceNames'] ?? null) !== [];
            if ($verbs === [] || $resources === []) {
                continue;
            }
            $allVerbs = in_array('*', $verbs, true);
            $allResources = in_array('*', $resources, true);
            $writes = $allVerbs || array_intersect($verbs, self::WRITE_VERBS) !== [];
            $reads = $allVerbs || array_intersect($verbs, self::READ_VERBS) !== [];
            $core = $groups === [] || in_array('', $groups, true) || in_array('*', $groups, true);
            if ($allVerbs && $allResources && in_array('*', $groups, true)) {
                $powers[] = self::POWER_ALL;
            } elseif ($allVerbs || $allResources) {
                $powers[] = self::POWER_WILDCARD;
            }
            // Lire les secrets donne les jetons des comptes de service du namespace (doc RBAC, rôle view).
            // Une règle limitée à des secrets nommés (resourceNames) sans « list » ne compte pas.
            if (
                $core && $reads && (in_array('secrets', $resources, true) || $allResources)
                && (!$named || in_array('list', $verbs, true) || $allVerbs)
            ) {
                $powers[] = self::POWER_SECRETS;
            }
            if ($core && $writes && ($allResources || array_intersect($resources, self::EXEC_RESOURCES) !== [])) {
                $powers[] = self::POWER_EXEC;
            }
            // Créer un pod permet de l'exécuter avec n'importe quel compte de service du namespace.
            if ($writes && ($allResources || array_intersect($resources, self::WORKLOAD_RESOURCES) !== [])) {
                $powers[] = self::POWER_WORKLOADS;
            }
            if (
                array_intersect($verbs, self::ESCALATE_VERBS) !== []
                || ($writes && ($allResources || array_intersect($resources, self::RBAC_RESOURCES) !== []))
            ) {
                $powers[] = self::POWER_ESCALATE;
            }
        }
        $powers = array_values(array_unique($powers));
        usort($powers, static fn (string $a, string $b): int
            => array_search($a, self::POWERS, true) <=> array_search($b, self::POWERS, true));

        return $powers;
    }

    /**
     * Niveau d'un rôle d'après son nom et ses pouvoirs.
     *
     * @param list<string> $powers
     */
    public static function level(string $kind, string $name, array $powers): string
    {
        $clusterAdmin = $kind === self::KIND_CLUSTER_ROLE && $name === 'cluster-admin';
        if ($clusterAdmin || in_array(self::POWER_ALL, $powers, true)) {
            return self::LEVEL_CLUSTER_ADMIN;
        }

        return $powers === [] ? self::LEVEL_LIMITED : self::LEVEL_PRIVILEGED;
    }

    /**
     * Rôles connus, par clé « kind/namespace/name » (namespace vide pour un ClusterRole).
     *
     * @param array<mixed>|null $clusterRoles null : liste non lue.
     * @param array<mixed>|null $roles null : liste non lue.
     * @return array<string, RoleInfo>
     */
    public static function roles(?array $clusterRoles, ?array $roles): array
    {
        $index = [];
        foreach ([self::KIND_CLUSTER_ROLE => $clusterRoles, self::KIND_ROLE => $roles] as $kind => $items) {
            foreach ($items ?? [] as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $metadata = self::metadata($item);
                $name = self::name($metadata['name'] ?? null);
                if ($name === '') {
                    continue;
                }
                $namespace = $kind === self::KIND_ROLE ? self::name($metadata['namespace'] ?? null) : '';
                $rules = is_array($item['rules'] ?? null) ? array_values($item['rules']) : [];
                $powers = self::powers($rules);
                $index[self::roleKey($kind, $namespace, $name)] = [
                    'kind'   => $kind,
                    'name'   => $name,
                    'level'  => self::level($kind, $name, $powers),
                    'powers' => $powers,
                    'rules'  => count($rules),
                ];
            }
        }

        return $index;
    }

    public static function roleKey(string $kind, string $namespace, string $name): string
    {
        return $kind . '/' . $namespace . '/' . $name;
    }

    /**
     * Revue complète : une ligne par liaison et par sujet, un compte rendu par compte de service lié
     * ou porteur d'un jeton longue durée (référencé dans son champ `secrets`).
     *
     * @param array{clusterroles?: array<mixed>|null, roles?: array<mixed>|null,
     *     clusterrolebindings?: array<mixed>|null, rolebindings?: array<mixed>|null,
     *     serviceaccounts?: array<mixed>|null} $lists
     *     Une liste absente ou null n'a pas été lue (rien n'en est déduit).
     * @return array{bindings: list<Binding>, service_accounts: list<Account>, roles: array<string, RoleInfo>}
     */
    public static function evaluate(array $lists): array
    {
        $rolesRead = ($lists['clusterroles'] ?? null) !== null;
        $namespacedRolesRead = ($lists['roles'] ?? null) !== null;
        $roles = self::roles($lists['clusterroles'] ?? null, $lists['roles'] ?? null);

        // Comptes de service connus, par « namespace/name ».
        $accountsRead = ($lists['serviceaccounts'] ?? null) !== null;
        $accounts = [];
        foreach ($lists['serviceaccounts'] ?? [] as $item) {
            if (!is_array($item)) {
                continue;
            }
            $metadata = self::metadata($item);
            $name = self::name($metadata['name'] ?? null);
            $namespace = self::name($metadata['namespace'] ?? null);
            if ($name === '' || $namespace === '') {
                continue;
            }
            $automount = $item['automountServiceAccountToken'] ?? null;
            $legacy = 0;
            foreach (is_array($item['secrets'] ?? null) ? $item['secrets'] : [] as $secret) {
                $legacy += is_array($secret) && self::name($secret['name'] ?? null) !== '' ? 1 : 0;
            }
            $accounts[$namespace . '/' . $name] = [
                'namespace'      => $namespace,
                'name'           => $name,
                'automount'      => is_bool($automount) ? $automount : null,
                'legacy_secrets' => $legacy,
                'level'          => self::LEVEL_LIMITED,
                'bindings'       => 0,
                'is_default'     => $name === self::DEFAULT_ACCOUNT_NAME,
                'findings'       => [],
                'severity'       => '',
            ];
        }

        // Liaisons : une ligne par sujet.
        $bindings = [];
        $sources = [
            self::KIND_CLUSTER_ROLE_BINDING => $lists['clusterrolebindings'] ?? [],
            self::KIND_ROLE_BINDING         => $lists['rolebindings'] ?? [],
        ];
        foreach ($sources as $bindingKind => $items) {
            foreach ($items as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $metadata = self::metadata($item);
                $bindingName = self::name($metadata['name'] ?? null);
                if ($bindingName === '') {
                    continue;
                }
                $bindingNamespace = $bindingKind === self::KIND_ROLE_BINDING
                    ? self::name($metadata['namespace'] ?? null) : '';
                $labels = is_array($metadata['labels'] ?? null) ? $metadata['labels'] : [];
                $isDefault = ($labels[self::BOOTSTRAP_LABEL] ?? null) === self::BOOTSTRAP_VALUE;
                $roleRef = is_array($item['roleRef'] ?? null) ? $item['roleRef'] : [];
                $roleKind = self::name($roleRef['kind'] ?? null) === self::KIND_ROLE
                    ? self::KIND_ROLE : self::KIND_CLUSTER_ROLE;
                $roleName = self::name($roleRef['name'] ?? null);
                $roleNamespace = $roleKind === self::KIND_ROLE ? $bindingNamespace : '';
                $role = $roles[self::roleKey($roleKind, $roleNamespace, $roleName)] ?? null;
                $listRead = $roleKind === self::KIND_ROLE ? $namespacedRolesRead : $rolesRead;
                $level = $role !== null ? $role['level'] : self::LEVEL_UNKNOWN;
                if ($role === null && $roleKind === self::KIND_CLUSTER_ROLE && $roleName === 'cluster-admin') {
                    // Rôle par défaut : son sens est connu même sans lire les ClusterRoles.
                    $level = self::LEVEL_CLUSTER_ADMIN;
                }
                $powers = $role !== null ? $role['powers'] : [];
                $missingRole = $role === null && $listRead && $level === self::LEVEL_UNKNOWN;

                foreach (is_array($item['subjects'] ?? null) ? $item['subjects'] : [] as $subject) {
                    if (!is_array($subject)) {
                        continue;
                    }
                    $subjectKind = self::name($subject['kind'] ?? null);
                    $subjectName = self::name($subject['name'] ?? null);
                    $kinds = [self::SUBJECT_USER, self::SUBJECT_GROUP, self::SUBJECT_SERVICE_ACCOUNT];
                    if ($subjectName === '' || !in_array($subjectKind, $kinds, true)) {
                        continue;
                    }
                    $subjectNamespace = '';
                    $known = -1;
                    if ($subjectKind === self::SUBJECT_SERVICE_ACCOUNT) {
                        $subjectNamespace = self::name($subject['namespace'] ?? null);
                        if ($subjectNamespace === '') {
                            $subjectNamespace = $bindingNamespace;
                        }
                        $accountKey = $subjectNamespace . '/' . $subjectName;
                        if ($accountsRead) {
                            $known = isset($accounts[$accountKey]) ? 1 : 0;
                        }
                        // Liaisons par défaut de Kubernetes (contrôleurs de kube-system) : ni niveau ni
                        // compte à revoir, sinon chaque contrôleur ressort (constaté sur k3s).
                        if (isset($accounts[$accountKey]) && !$isDefault) {
                            $accounts[$accountKey]['bindings']++;
                            if (self::LEVEL_RANK[$level] < self::LEVEL_RANK[$accounts[$accountKey]['level']]) {
                                $accounts[$accountKey]['level'] = $level;
                            }
                        }
                    }
                    $findings = self::bindingFindings(
                        $bindingKind,
                        $level,
                        $subjectKind,
                        $subjectName,
                        $isDefault,
                        $known,
                        $missingRole
                    );
                    $bindings[] = [
                        'binding_kind'      => $bindingKind,
                        'binding_namespace' => $bindingNamespace,
                        'binding_name'      => $bindingName,
                        'role_kind'         => $roleKind,
                        'role_name'         => $roleName,
                        'role_level'        => $level,
                        'role_powers'       => $powers,
                        'subject_kind'      => $subjectKind,
                        'subject_name'      => $subjectName,
                        'subject_namespace' => $subjectNamespace,
                        'is_default'        => $isDefault,
                        'subject_known'     => $known,
                        'findings'          => $findings,
                        'severity'          => self::worst($findings),
                    ];
                }
            }
        }

        // Écarts des comptes de service : jeton longue durée, jeton monté d'office sur un compte à privilèges.
        $result = [];
        foreach ($accounts as $account) {
            $findings = [];
            $privileged = in_array($account['level'], [self::LEVEL_CLUSTER_ADMIN, self::LEVEL_PRIVILEGED], true);
            if ($account['legacy_secrets'] > 0) {
                $findings[] = self::LONG_LIVED_TOKEN;
            }
            if ($privileged && $account['automount'] !== false) {
                $findings[] = self::AUTOMOUNT;
            }
            if ($account['is_default'] && $account['bindings'] > 0) {
                // Compte `default` lié à un rôle : tout pod du namespace sans compte nommé en hérite.
                $findings[] = self::DEFAULT_ACCOUNT;
            }
            if ($findings === [] && $account['bindings'] === 0) {
                // Compte ordinaire sans liaison ni jeton : rien à revoir.
                continue;
            }
            $account['findings'] = $findings;
            $account['severity'] = self::worst(array_map(
                static fn (string $code): string => $code === self::LONG_LIVED_TOKEN && $privileged
                    ? self::LONG_LIVED_TOKEN . ':' . self::SEVERITY_HIGH : $code,
                $findings
            ));
            $result[] = $account;
        }

        return ['bindings' => $bindings, 'service_accounts' => $result, 'roles' => $roles];
    }

    /**
     * Gravité d'un écart ; un code suffixé « :gravité » impose la sienne.
     */
    public static function severityOf(string $code): string
    {
        if (str_contains($code, ':')) {
            return substr($code, (int) strpos($code, ':') + 1);
        }

        return match ($code) {
            self::SA_CLUSTER_ADMIN, self::BROAD_SUBJECT => self::SEVERITY_CRITICAL,
            self::SA_PRIVILEGED, self::USER_CLUSTER_ADMIN => self::SEVERITY_HIGH,
            self::UNKNOWN_SUBJECT, self::LONG_LIVED_TOKEN, self::DEFAULT_ACCOUNT => self::SEVERITY_MEDIUM,
            default => self::SEVERITY_LOW,
        };
    }

    /**
     * Gravité la plus haute d'une liste d'écarts, vide sans écart.
     *
     * @param list<string> $codes
     */
    public static function worst(array $codes): string
    {
        $worst = '';
        foreach ($codes as $code) {
            $severity = self::severityOf($code);
            if ($worst === '' || self::rank($severity) < self::rank($worst)) {
                $worst = $severity;
            }
        }

        return $worst;
    }

    public static function rank(string $severity): int
    {
        $rank = array_search($severity, self::SEVERITIES, true);

        return $rank === false ? count(self::SEVERITIES) : $rank;
    }

    /**
     * Écarts d'une liaison pour un sujet.
     *
     * @return list<string>
     */
    private static function bindingFindings(
        string $bindingKind,
        string $level,
        string $subjectKind,
        string $subjectName,
        bool $isDefault,
        int $known,
        bool $missingRole
    ): array {
        $findings = [];
        if ($missingRole) {
            $findings[] = self::MISSING_ROLE;
        }
        if ($isDefault) {
            // Objets créés par Kubernetes (cluster-admin pour system:masters...) : ni écart, ni revue.
            return $findings;
        }
        $privileged = in_array($level, [self::LEVEL_CLUSTER_ADMIN, self::LEVEL_PRIVILEGED], true);
        $clusterWide = $bindingKind === self::KIND_CLUSTER_ROLE_BINDING;
        if ($subjectKind === self::SUBJECT_SERVICE_ACCOUNT) {
            if ($level === self::LEVEL_CLUSTER_ADMIN && $clusterWide) {
                $findings[] = self::SA_CLUSTER_ADMIN;
            } elseif ($privileged) {
                $findings[] = self::SA_PRIVILEGED;
            }
            if ($subjectName === self::DEFAULT_ACCOUNT_NAME) {
                $findings[] = self::DEFAULT_ACCOUNT;
            }
            if ($known === 0) {
                $findings[] = self::UNKNOWN_SUBJECT;
            }
        } elseif ($subjectKind === self::SUBJECT_GROUP && self::isBroadGroup($subjectName)) {
            if ($privileged || $subjectName === 'system:unauthenticated') {
                $findings[] = self::BROAD_SUBJECT;
            }
        } elseif ($level === self::LEVEL_CLUSTER_ADMIN && $clusterWide && $subjectName !== self::GROUP_MASTERS) {
            $findings[] = self::USER_CLUSTER_ADMIN;
        }

        return $findings;
    }

    /**
     * Groupe qui désigne tout le monde, ou tous les comptes de service (d'un namespace ou du cluster).
     */
    public static function isBroadGroup(string $name): bool
    {
        return in_array($name, self::BROAD_GROUPS, true) || str_starts_with($name, 'system:serviceaccounts:');
    }

    /**
     * @param array<string, mixed> $item
     * @return array<string, mixed>
     */
    private static function metadata(array $item): array
    {
        return is_array($item['metadata'] ?? null) ? $item['metadata'] : [];
    }

    private static function name(mixed $value): string
    {
        return is_string($value) ? mb_substr(trim($value), 0, self::NAME_MAX) : '';
    }

    /**
     * Chaînes d'une liste JSON, en minuscules.
     *
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }
        $out = [];
        foreach ($value as $entry) {
            if (is_string($entry) && $entry !== '') {
                $out[] = strtolower($entry);
            }
        }

        return $out;
    }
}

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

namespace GlpiPlugin\Dockerinventory\Portainer;

use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;

/**
 * Revue des accès d'un serveur Portainer (#81) : utilisateurs, équipes, accès par environnement,
 * jetons d'API, à partir des listes lues en lecture seule par PortainerAccessReader.
 *
 * Références (API Portainer CE, code source officiel et documentation) :
 * - API : https://api-docs.portainer.io/?edition=ce&version=2.45.4 (renvoyé par
 *   https://docs.portainer.io/api/docs) ;
 * - structures User (Id, Username, Role : 1 administrateur, 2 utilisateur standard), APIKey
 *   (id, userId, description, prefix, dateCreated, lastUsed, horodatages Unix), Team (Id, Name),
 *   TeamMembership (Id, UserID, TeamID, Role : 1 chef d'équipe, 2 membre), Endpoint et EndpointGroup
 *   (UserAccessPolicies, TeamAccessPolicies : identifiant vers {RoleId}), Settings
 *   (AuthenticationMethod : 1 interne, 2 LDAP, 3 OAuth) :
 *   https://github.com/portainer/portainer/blob/develop/api/portainer.go ;
 * - l'administrateur initial (Id 1) se connecte toujours par l'authentification interne, même avec
 *   LDAP ou OAuth (isUserInitialAdmin) :
 *   https://github.com/portainer/portainer/blob/develop/api/http/handler/auth/authenticate.go ;
 * - un administrateur Portainer a accès à tous les environnements ; un utilisateur standard
 *   seulement à ceux qui lui sont donnés, directement, par un groupe d'environnements ou par une
 *   équipe (https://docs.portainer.io/admin/user/users,
 *   https://docs.portainer.io/admin/environments/groups).
 *
 * Portainer CE ne publie pas la date de dernière connexion d'un utilisateur : l'inactivité se juge
 * ici par la dernière utilisation des jetons d'API (lastUsed) et, à l'affichage, par le compte GLPI
 * rapproché (désactivé ou supprimé). Les journaux d'authentification et d'activité sont réservés à
 * Portainer Business : ils ne sont pas lus.
 *
 * Classe sans état ni base de données : testable à l'unité sur des listes JSON.
 *
 * @phpstan-type Access array{id: int, name: string, via: list<array{kind: string, team: string, group: string}>}
 * @phpstan-type UserReview array{portainer_id: int, username: string, role: string, is_initial_admin: bool,
 *     is_local: bool, teams: list<array{name: string, leader: bool}>, environments: list<Access>,
 *     environments_count: int, tokens: int, tokens_idle: int, token_last_used: int,
 *     findings: list<string>, severity: string}
 */
final class PortainerAccessMapper
{
    public const ROLE_ADMIN = 'admin';
    public const ROLE_STANDARD = 'standard';

    /** Méthode d'authentification de l'instance (Settings.AuthenticationMethod). */
    public const AUTH_INTERNAL = 1;
    public const AUTH_LDAP = 2;
    public const AUTH_OAUTH = 3;

    /** Administrateur initial, toujours en authentification interne. */
    public const INITIAL_ADMIN_ID = 1;

    /** Rôle d'appartenance à une équipe : chef d'équipe. */
    public const TEAM_LEADER = 1;

    /** Origine d'un accès. */
    public const VIA_USER = 'user';
    public const VIA_TEAM = 'team';

    /** Jeton d'API jamais utilisé ou inutilisé depuis plus de ce nombre de jours. */
    public const TOKEN_IDLE_DAYS = 90;

    /** Nombre de jetons inconnu (liste refusée ou non lue). */
    public const TOKENS_UNKNOWN = -1;

    /** Écarts. */
    public const ADMIN = 'portainer_admin';
    public const LOCAL_FALLBACK = 'local_fallback';
    public const LOCAL_ACCOUNT = 'local_account';
    public const ALL_ENVIRONMENTS = 'all_environments';
    public const NO_ACCESS = 'no_access';
    public const IDLE_TOKEN = 'idle_token';
    /** Écarts du rapprochement avec GLPI, ajoutés à l'affichage (PortainerAccess). */
    public const NO_GLPI_USER = 'no_glpi_user';
    public const GLPI_DISABLED = 'glpi_disabled';

    public const FINDINGS = [
        self::GLPI_DISABLED, self::ADMIN, self::LOCAL_FALLBACK, self::ALL_ENVIRONMENTS, self::IDLE_TOKEN,
        self::NO_GLPI_USER, self::NO_ACCESS, self::LOCAL_ACCOUNT,
    ];

    private const NAME_MAX = 255;

    /**
     * @param list<array<string, mixed>> $users
     * @param list<array<string, mixed>> $teams
     * @param list<array<string, mixed>> $memberships
     * @param list<array<string, mixed>> $groups
     * @param list<array<string, mixed>> $endpoints
     * @param array<int, list<array<string, mixed>>|null> $tokens Jetons par utilisateur, null si non lus.
     * @return list<UserReview>
     */
    public static function evaluate(
        array $users,
        array $teams,
        array $memberships,
        array $groups,
        array $endpoints,
        array $tokens,
        int $authMethod,
        int $now
    ): array {
        $teamNames = [];
        foreach ($teams as $team) {
            $teamNames[(int) ($team['Id'] ?? 0)] = self::name($team['Name'] ?? '');
        }
        $userTeams = [];
        foreach ($memberships as $membership) {
            $team = (int) ($membership['TeamID'] ?? 0);
            $leader = (int) ($membership['Role'] ?? 0) === self::TEAM_LEADER;
            $userTeams[(int) ($membership['UserID'] ?? 0)][$team] = $leader;
        }
        $groupsById = [];
        foreach ($groups as $group) {
            $groupsById[(int) ($group['Id'] ?? 0)] = $group;
        }
        $total = count($endpoints);

        $reviews = [];
        foreach ($users as $user) {
            $id = (int) ($user['Id'] ?? 0);
            if ($id <= 0) {
                continue;
            }
            $admin = (int) ($user['Role'] ?? 0) === 1;
            $myTeams = $userTeams[$id] ?? [];
            $environments = [];
            foreach ($endpoints as $endpoint) {
                $via = $admin ? [] : self::via($endpoint, $groupsById, $id, $myTeams, $teamNames);
                if ($admin || $via !== []) {
                    $environments[] = [
                        'id'   => (int) ($endpoint['Id'] ?? 0),
                        'name' => self::name($endpoint['Name'] ?? ''),
                        'via'  => $via,
                    ];
                }
            }
            $userTokens = $tokens[$id] ?? null;
            [$count, $idle, $lastUsed] = self::tokens($userTokens, $now);

            $findings = [];
            if ($admin) {
                $findings[] = self::ADMIN;
            }
            $initial = $id === self::INITIAL_ADMIN_ID;
            $local = $authMethod === self::AUTH_INTERNAL || $initial;
            if ($authMethod !== self::AUTH_INTERNAL && $initial) {
                $findings[] = self::LOCAL_FALLBACK;
            } elseif ($authMethod === self::AUTH_INTERNAL) {
                $findings[] = self::LOCAL_ACCOUNT;
            }
            if (!$admin && $total >= 2 && count($environments) === $total) {
                $findings[] = self::ALL_ENVIRONMENTS;
            }
            $leader = in_array(true, $myTeams, true);
            if (!$admin && $environments === [] && !$leader) {
                $findings[] = self::NO_ACCESS;
            }
            if ($idle > 0) {
                $findings[] = self::IDLE_TOKEN;
            }
            $teamList = [];
            foreach ($myTeams as $team => $isLeader) {
                $teamList[] = ['name' => $teamNames[$team] ?? ('#' . $team), 'leader' => $isLeader];
            }

            $reviews[] = [
                'portainer_id'       => $id,
                'username'           => self::name($user['Username'] ?? ''),
                'role'               => $admin ? self::ROLE_ADMIN : self::ROLE_STANDARD,
                'is_initial_admin'   => $initial,
                'is_local'           => $local,
                'teams'              => $teamList,
                'environments'       => $environments,
                'environments_count' => count($environments),
                'tokens'             => $count,
                'tokens_idle'        => $idle,
                'token_last_used'    => $lastUsed,
                'findings'           => self::sorted($findings),
                'severity'           => self::worst($findings),
            ];
        }

        return $reviews;
    }

    /**
     * Gravité d'un écart (mêmes niveaux que la revue Kubernetes).
     */
    public static function severityOf(string $code): string
    {
        return match ($code) {
            self::GLPI_DISABLED => RbacMapper::SEVERITY_CRITICAL,
            self::ADMIN => RbacMapper::SEVERITY_HIGH,
            self::LOCAL_FALLBACK, self::ALL_ENVIRONMENTS, self::IDLE_TOKEN, self::NO_GLPI_USER
                => RbacMapper::SEVERITY_MEDIUM,
            default => RbacMapper::SEVERITY_LOW,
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
            if ($worst === '' || RbacMapper::rank($severity) < RbacMapper::rank($worst)) {
                $worst = $severity;
            }
        }

        return $worst;
    }

    /**
     * Écarts dans l'ordre d'affichage (du plus grave au moins grave), sans doublon.
     *
     * @param list<string> $codes
     * @return list<string>
     */
    public static function sorted(array $codes): array
    {
        return array_values(array_filter(
            self::FINDINGS,
            static fn (string $code): bool => in_array($code, $codes, true)
        ));
    }

    /**
     * Méthode d'authentification lue dans les réglages publics, interne par défaut.
     *
     * @param array<string, mixed> $settings
     */
    public static function authMethod(array $settings): int
    {
        $method = (int) ($settings['AuthenticationMethod'] ?? self::AUTH_INTERNAL);

        return in_array($method, [self::AUTH_INTERNAL, self::AUTH_LDAP, self::AUTH_OAUTH], true)
            ? $method
            : self::AUTH_INTERNAL;
    }

    /**
     * Par où un utilisateur standard atteint un environnement : directement, par le groupe de
     * l'environnement, par une de ses équipes (sur l'environnement ou sur son groupe).
     *
     * @param array<string, mixed> $endpoint
     * @param array<int, array<string, mixed>> $groups
     * @param array<int, bool> $myTeams Équipes de l'utilisateur (identifiant => chef d'équipe).
     * @param array<int, string> $teamNames
     * @return list<array{kind: string, team: string, group: string}>
     */
    private static function via(array $endpoint, array $groups, int $userId, array $myTeams, array $teamNames): array
    {
        $group = $groups[(int) ($endpoint['GroupId'] ?? 0)] ?? null;
        $groupName = is_array($group) ? self::name($group['Name'] ?? '') : '';
        $scopes = [['policies' => $endpoint, 'group' => '']];
        if (is_array($group)) {
            $scopes[] = ['policies' => $group, 'group' => $groupName];
        }
        $via = [];
        foreach ($scopes as $scope) {
            if (in_array($userId, self::policyIds($scope['policies']['UserAccessPolicies'] ?? null), true)) {
                $via[] = ['kind' => self::VIA_USER, 'team' => '', 'group' => $scope['group']];
            }
            foreach (self::policyIds($scope['policies']['TeamAccessPolicies'] ?? null) as $team) {
                if (array_key_exists($team, $myTeams)) {
                    $via[] = [
                        'kind'  => self::VIA_TEAM,
                        'team'  => $teamNames[$team] ?? ('#' . $team),
                        'group' => $scope['group'],
                    ];
                }
            }
        }

        return $via;
    }

    /**
     * Identifiants d'une table d'accès ({"2": {"RoleId": 0}}), vide si absente.
     *
     * @return list<int>
     */
    private static function policyIds(mixed $policies): array
    {
        if (!is_array($policies)) {
            return [];
        }
        $ids = [];
        foreach (array_keys($policies) as $key) {
            if (is_numeric($key) && (int) $key > 0) {
                $ids[] = (int) $key;
            }
        }

        return $ids;
    }

    /**
     * Jetons d'API d'un utilisateur : nombre, jetons inactifs (jamais utilisés, ou pas depuis
     * TOKEN_IDLE_DAYS jours, en comptant depuis leur création s'ils n'ont jamais servi), date de
     * dernière utilisation (Unix, 0 si aucune).
     *
     * @param list<array<string, mixed>>|null $tokens
     * @return array{0: int, 1: int, 2: int}
     */
    private static function tokens(?array $tokens, int $now): array
    {
        if ($tokens === null) {
            return [self::TOKENS_UNKNOWN, 0, 0];
        }
        $limit = $now - self::TOKEN_IDLE_DAYS * 86400;
        $idle = 0;
        $last = 0;
        foreach ($tokens as $token) {
            $used = (int) ($token['lastUsed'] ?? 0);
            $created = (int) ($token['dateCreated'] ?? 0);
            $last = max($last, $used);
            if (max($used, $created) < $limit || ($used === 0 && $created === 0)) {
                $idle++;
            }
        }

        return [count($tokens), $idle, $last];
    }

    private static function name(mixed $value): string
    {
        return is_scalar($value) ? mb_substr(trim((string) $value), 0, self::NAME_MAX) : '';
    }
}

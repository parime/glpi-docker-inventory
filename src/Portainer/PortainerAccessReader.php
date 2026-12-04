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

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\PortainerAccess;

/**
 * Lecture des accès d'un serveur Portainer (#81), sur clic depuis Parc > Inventaire Docker >
 * Accès et activité > Portainer : réglages publics (méthode d'authentification), utilisateur du
 * jeton, utilisateurs, équipes, appartenances, groupes d'environnements, environnements et jetons
 * d'API de chaque utilisateur. Uniquement des GET (PortainerClient), rien n'est modifié.
 *
 * Droits du jeton (code source officiel, api/http/handler) : la liste des utilisateurs est refusée
 * (403) à un utilisateur standard et filtrée pour un chef d'équipe ; seul un administrateur voit
 * tout. Portainer CE n'a pas de rôle « lecture seule » : la revue complète demande le jeton d'un
 * administrateur. Un refus est enregistré et dit dans l'écran, la revue précédente est gardée.
 * Un administrateur ne lit pas les jetons d'API d'un autre administrateur (403) : leur nombre
 * reste inconnu.
 *
 * Compte rendu dans les champs last_rbac_* de la connexion (ceux de la lecture des droits d'un
 * cluster Kubernetes, #90 : une connexion est l'un ou l'autre).
 *
 * @phpstan-type AccessReport array{status: int, auth_method: int, token_role: string,
 *     counts: array{users: int, admins: int, local: int, idle_tokens: int, findings: int},
 *     errors: list<array{endpoint: string, code: string}>, warnings: list<array{endpoint: string, code: string}>}
 */
final class PortainerAccessReader
{
    /** Utilisateur du jeton : administrateur, chef d'équipe, standard, inconnu. */
    public const TOKEN_ADMIN = 'admin';
    public const TOKEN_LEADER = 'leader';
    public const TOKEN_STANDARD = 'standard';

    /** Avertissement : liste secondaire refusée (403), revue faite sans elle. */
    public const WARNING_FORBIDDEN = 'portainer_forbidden_list';

    /** Avertissement : liste des utilisateurs filtrée par Portainer (jeton d'un chef d'équipe). */
    public const WARNING_PARTIAL_USERS = 'partial_users';

    /** Lectures des jetons d'API au plus (une requête par utilisateur). */
    public const MAX_TOKEN_READS = 200;

    /** @var \Closure(Connection): PortainerClient */
    private \Closure $clientFactory;

    /**
     * @param (\Closure(Connection): PortainerClient)|null $clientFactory
     */
    public function __construct(?\Closure $clientFactory = null)
    {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): PortainerClient
            => $connection->getClient();
    }

    /**
     * @return AccessReport
     */
    public function read(Connection $connection): array
    {
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        $report = [
            'status'      => Connection::STATUS_OK,
            'auth_method' => PortainerAccessMapper::AUTH_INTERNAL,
            'token_role'  => '',
            'counts'      => ['users' => 0, 'admins' => 0, 'local' => 0, 'idle_tokens' => 0, 'findings' => 0],
            'errors'      => [],
            'warnings'    => [],
        ];
        $client = ($this->clientFactory)($connection);

        $settings = $this->call(static fn (): array => $client->publicSettings(), 'settings/public', $report);
        $report['auth_method'] = PortainerAccessMapper::authMethod($settings ?? []);
        $me = $this->call(static fn (): array => $client->me(), 'users/me', $report);
        $users = $settings === null
            ? null
            : $this->call(static fn (): array => $client->users(), 'users', $report, true);

        if ($users === null) {
            // Rien à revoir (jeton refusé, standard, serveur injoignable) : la revue précédente est gardée.
            $report['status'] = Connection::STATUS_ERROR;
            if ($report['errors'] === []) {
                $report['errors'][] = ['endpoint' => 'users', 'code' => PortainerException::FORBIDDEN];
            }
            $report['token_role'] = self::tokenRole($me, []);
            $this->save($connection, $report, $now);

            return $report;
        }
        $teams = $this->call(static fn (): array => $client->teams(), 'teams', $report);
        $memberships = $this->call(static fn (): array => $client->teamMemberships(), 'team_memberships', $report);
        $groups = $this->call(static fn (): array => $client->endpointGroups(), 'endpoint_groups', $report);
        $endpoints = $this->call(static fn (): array => $client->endpoints(), 'endpoints', $report);
        $report['token_role'] = self::tokenRole($me, $memberships ?? []);
        if ($report['token_role'] !== self::TOKEN_ADMIN) {
            $report['warnings'][] = ['endpoint' => 'users', 'code' => self::WARNING_PARTIAL_USERS];
        }

        $meId = (int) ($me['Id'] ?? 0);
        $tokens = [];
        $reads = 0;
        foreach ($users as $user) {
            $id = (int) ($user['Id'] ?? 0);
            // Portainer refuse les jetons d'un autre administrateur (403) : inutile de demander.
            $otherAdmin = (int) ($user['Role'] ?? 0) === 1 && $id !== $meId;
            if ($id <= 0 || $otherAdmin || $reads >= self::MAX_TOKEN_READS) {
                continue;
            }
            $reads++;
            try {
                $tokens[$id] = $client->userTokens($id);
            } catch (PortainerException) {
                $tokens[$id] = null;
            }
        }

        $reviews = PortainerAccessMapper::evaluate(
            $users,
            $teams ?? [],
            $memberships ?? [],
            $groups ?? [],
            $endpoints ?? [],
            $tokens,
            $report['auth_method'],
            (int) strtotime($now)
        );
        $this->store($connection, $reviews, $now);
        $report['counts'] = self::counts($reviews);
        if ($report['errors'] !== []) {
            $report['status'] = Connection::STATUS_PARTIAL;
        } elseif ($report['warnings'] !== []) {
            $report['status'] = Connection::STATUS_WARNING;
        }
        $this->save($connection, $report, $now);

        return $report;
    }

    /**
     * @param list<array<string, mixed>> $reviews
     * @return array{users: int, admins: int, local: int, idle_tokens: int, findings: int}
     */
    public static function counts(array $reviews): array
    {
        $counts = ['users' => 0, 'admins' => 0, 'local' => 0, 'idle_tokens' => 0, 'findings' => 0];
        foreach ($reviews as $review) {
            $counts['users']++;
            $counts['admins'] += $review['role'] === PortainerAccessMapper::ROLE_ADMIN ? 1 : 0;
            $counts['local'] += $review['is_local'] ? 1 : 0;
            $counts['idle_tokens'] += (int) $review['tokens_idle'];
            $counts['findings'] += $review['findings'] !== [] ? 1 : 0;
        }

        return $counts;
    }

    /**
     * Listes que le jeton n'a pas le droit de lire (403), d'après un compte rendu.
     *
     * @param array<string, mixed>|null $report
     * @return list<string>
     */
    public static function forbidden(?array $report): array
    {
        $forbidden = [];
        $entries = array_merge(
            is_array($report['errors'] ?? null) ? $report['errors'] : [],
            is_array($report['warnings'] ?? null) ? $report['warnings'] : []
        );
        foreach ($entries as $entry) {
            $code = is_array($entry) ? (string) ($entry['code'] ?? '') : '';
            $endpoint = is_array($entry) ? (string) ($entry['endpoint'] ?? '') : '';
            $denied = in_array($code, [PortainerException::FORBIDDEN, self::WARNING_FORBIDDEN], true);
            if ($denied && $endpoint !== '' && !in_array($endpoint, $forbidden, true)) {
                $forbidden[] = $endpoint;
            }
        }

        return $forbidden;
    }

    /**
     * Rôle de l'utilisateur du jeton : administrateur, chef d'équipe (d'après les appartenances
     * lues), standard ; vide si /users/me n'a pas répondu.
     *
     * @param array<string, mixed>|null $me
     * @param list<array<string, mixed>> $memberships
     */
    public static function tokenRole(?array $me, array $memberships): string
    {
        if ($me === null || (int) ($me['Id'] ?? 0) <= 0) {
            return '';
        }
        if ((int) ($me['Role'] ?? 0) === 1) {
            return self::TOKEN_ADMIN;
        }
        foreach ($memberships as $membership) {
            $mine = (int) ($membership['UserID'] ?? 0) === (int) $me['Id'];
            if ($mine && (int) ($membership['Role'] ?? 0) === PortainerAccessMapper::TEAM_LEADER) {
                return self::TOKEN_LEADER;
            }
        }

        return self::TOKEN_STANDARD;
    }

    /**
     * Un appel, ou null en cas d'échec (refus noté en avertissement, autre échec en erreur ; la
     * liste des utilisateurs, indispensable, est toujours une erreur).
     *
     * @template T of array
     * @param \Closure(): T $call
     * @param AccessReport $report
     * @return T|null
     */
    private function call(\Closure $call, string $endpoint, array &$report, bool $required = false): ?array
    {
        try {
            return $call();
        } catch (PortainerException $e) {
            if ($required || $e->getMessage() !== PortainerException::FORBIDDEN) {
                $report['errors'][] = ['endpoint' => $endpoint, 'code' => $e->getMessage()];
            } else {
                $report['warnings'][] = ['endpoint' => $endpoint, 'code' => self::WARNING_FORBIDDEN];
            }

            return null;
        }
    }

    /**
     * @param AccessReport $report
     */
    private function save(Connection $connection, array $report, string $now): void
    {
        global $DB;

        $DB->update(Connection::getTable(), [
            'last_rbac_date'   => $now,
            'last_rbac_status' => $report['status'],
            'last_rbac_report' => (string) json_encode($report),
        ], ['id' => (int) $connection->getID()]);
        $connection->getFromDB((int) $connection->getID());
    }

    /**
     * Remplace les lignes de la connexion par la revue.
     *
     * @param list<array<string, mixed>> $reviews
     */
    private function store(Connection $connection, array $reviews, string $now): void
    {
        global $DB;

        $connectionId = (int) $connection->getID();
        $entityId = (int) ($connection->fields['entities_id'] ?? 0);
        $DB->delete(PortainerAccess::TABLE, ['plugin_dockerinventory_connections_id' => $connectionId]);
        foreach ($reviews as $review) {
            $DB->insert(PortainerAccess::TABLE, [
                'entities_id'                           => $entityId,
                'plugin_dockerinventory_connections_id' => $connectionId,
                'portainer_id'                          => (int) $review['portainer_id'],
                'username'                              => (string) $review['username'],
                'role'                                  => (string) $review['role'],
                'is_initial_admin'                      => $review['is_initial_admin'] ? 1 : 0,
                'is_local'                              => $review['is_local'] ? 1 : 0,
                'teams'                                 => (string) json_encode($review['teams']),
                'environments'                          => (string) json_encode($review['environments']),
                'environments_count'                    => (int) $review['environments_count'],
                'tokens'                                => (int) $review['tokens'],
                'tokens_idle'                           => (int) $review['tokens_idle'],
                'token_last_used'                       => $review['token_last_used'] > 0
                    ? date('Y-m-d H:i:s', (int) $review['token_last_used'])
                    : null,
                'findings'                              => implode(',', $review['findings']),
                'severity'                              => (string) $review['severity'],
                'date_creation'                         => $now,
            ]);
        }
    }
}

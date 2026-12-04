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

namespace GlpiPlugin\Dockerinventory;

use CommonGLPI;
use DbUtils;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessMapper as Mapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessReader;
use User;

/**
 * Écran « Utilisateurs Portainer » de Parc > Inventaire Docker > Accès et activité (#81), rangé
 * sous l'onglet de la revue des droits Kubernetes (#90) : utilisateurs, équipes et accès par
 * environnement lus sur clic (PortainerAccessReader), une ligne par utilisateur et par serveur.
 * Les utilisateurs sont rapprochés des utilisateurs de GLPI (identifiant ou adresse de courriel) ;
 * un compte rapproché d'un utilisateur GLPI désactivé ou supprimé est signalé en premier
 * (ISO 27001, A.5.18 revue des droits, A.8.2 droits d'accès privilégiés). Le plugin constate ;
 * rien n'est modifié dans Portainer.
 */
class PortainerAccess extends CommonGLPI
{
    public const TABLE = 'glpi_plugin_dockerinventory_portainerusers';

    public static function getTypeName($nb = 0)
    {
        return __('Utilisateurs Portainer', 'dockerinventory');
    }

    /**
     * @return string
     */
    public static function getIcon()
    {
        return 'ti ti-users-group';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_ACCESS_PORTAINER;
    }

    /**
     * Filtre valide : vide (à revoir), gravité ou « all ».
     */
    public static function filter(string $requested): string
    {
        return AccessReview::filter($requested);
    }

    /**
     * Écarts : libellé, explication, correction conseillée, gravité.
     *
     * @return array<string, array{label: string, help: string, fix: string, icon: string, severity: string}>
     */
    public static function infos(): array
    {
        $infos = [
            Mapper::GLPI_DISABLED => [
                'label' => __('Personne désactivée dans GLPI', 'dockerinventory'),
                'icon'  => 'ti ti-user-x',
                'help'  => __(
                    'Le compte GLPI de cette personne est désactivé, supprimé ou arrivé à sa date de fin.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Supprimer le compte Portainer ou le confier à une personne en poste.',
                    'dockerinventory'
                ),
            ],
            Mapper::ADMIN => [
                'label' => __('Administrateur Portainer', 'dockerinventory'),
                'icon'  => 'ti ti-crown',
                'help'  => __(
                    'Tous les environnements, tous les réglages, tous les utilisateurs : accès à privilèges.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Garder le moins d’administrateurs possible ; les autres en utilisateurs standard.',
                    'dockerinventory'
                ),
            ],
            Mapper::LOCAL_FALLBACK => [
                'label' => __('Compte local de secours', 'dockerinventory'),
                'icon'  => 'ti ti-lifebuoy',
                'help'  => __(
                    'L’administrateur initial se connecte toujours avec le mot de passe de Portainer, '
                    . 'même avec l’annuaire.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Mot de passe long gardé au coffre, usage tracé, revu à chaque départ d’administrateur.',
                    'dockerinventory'
                ),
            ],
            Mapper::ALL_ENVIRONMENTS => [
                'label' => __('Accès à tous les environnements', 'dockerinventory'),
                'icon'  => 'ti ti-world',
                'help'  => __(
                    'Cet utilisateur standard atteint chaque environnement, directement ou par une équipe.',
                    'dockerinventory'
                ),
                'fix'   => __('Limiter l’accès aux environnements utiles à son travail.', 'dockerinventory'),
            ],
            Mapper::IDLE_TOKEN => [
                'label' => __('Jeton d’API inutilisé', 'dockerinventory'),
                'icon'  => 'ti ti-key-off',
                'help'  => __('Un jeton d’API n’a pas servi depuis plus de 90 jours, ou jamais.', 'dockerinventory'),
                'fix'   => __('Supprimer le jeton dans Portainer s’il ne sert plus.', 'dockerinventory'),
            ],
            Mapper::NO_GLPI_USER => [
                'label' => __('Sans utilisateur GLPI', 'dockerinventory'),
                'icon'  => 'ti ti-user-question',
                'help'  => __(
                    'Aucun utilisateur GLPI ne porte cet identifiant ou cette adresse de courriel.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Identifier le titulaire (compte technique ou personne) ; supprimer le compte s’il est orphelin.',
                    'dockerinventory'
                ),
            ],
            Mapper::NO_ACCESS => [
                'label' => __('Aucun environnement', 'dockerinventory'),
                'icon'  => 'ti ti-door-off',
                'help'  => __('Le compte existe mais n’a accès à aucun environnement.', 'dockerinventory'),
                'fix'   => __('Supprimer le compte s’il ne sert plus.', 'dockerinventory'),
            ],
            Mapper::LOCAL_ACCOUNT => [
                'label' => __('Compte local', 'dockerinventory'),
                'icon'  => 'ti ti-home',
                'help'  => __(
                    'Portainer authentifie lui-même ce compte, hors annuaire : un départ ne le ferme pas.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Brancher Portainer sur l’annuaire (LDAP ou OAuth), ou fermer le compte à chaque départ.',
                    'dockerinventory'
                ),
            ],
        ];
        foreach (array_keys($infos) as $code) {
            $infos[$code]['severity'] = Mapper::severityOf($code);
        }

        return $infos;
    }

    /**
     * Méthodes d'authentification de l'instance.
     *
     * @return array<int, array{label: string, color: string, icon: string}>
     */
    public static function authInfos(): array
    {
        return [
            Mapper::AUTH_INTERNAL => [
                'label' => __('Comptes internes de Portainer', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-home',
            ],
            Mapper::AUTH_LDAP => [
                'label' => __('Annuaire LDAP', 'dockerinventory'),
                'color' => 'success',
                'icon'  => 'ti ti-address-book',
            ],
            Mapper::AUTH_OAUTH => [
                'label' => __('OAuth', 'dockerinventory'),
                'color' => 'success',
                'icon'  => 'ti ti-login',
            ],
        ];
    }

    /**
     * Utilisateur du jeton du plugin.
     *
     * @return array<string, array{label: string, color: string}>
     */
    public static function tokenInfos(): array
    {
        return [
            PortainerAccessReader::TOKEN_ADMIN => [
                'label' => __('Administrateur : revue complète', 'dockerinventory'),
                'color' => 'success',
            ],
            PortainerAccessReader::TOKEN_LEADER => [
                'label' => __('Chef d’équipe : seulement ses équipes', 'dockerinventory'),
                'color' => 'warning',
            ],
            PortainerAccessReader::TOKEN_STANDARD => [
                'label' => __('Utilisateur standard : liste refusée', 'dockerinventory'),
                'color' => 'danger',
            ],
        ];
    }

    /**
     * Connexions Portainer des entités actives avec leur dernière lecture des accès.
     *
     * @return list<array<string, mixed>>
     */
    public static function connectionRows(): array
    {
        global $DB;

        $colors = [
            Connection::STATUS_NEVER   => 'secondary',
            Connection::STATUS_OK      => 'success',
            Connection::STATUS_PARTIAL => 'warning',
            Connection::STATUS_ERROR   => 'danger',
            Connection::STATUS_WARNING => 'warning',
        ];
        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'name', 'is_active', 'last_rbac_date', 'last_rbac_status', 'last_rbac_report'],
                'FROM'   => Connection::getTable(),
                'WHERE'  => ['type' => Connection::TYPE_PORTAINER]
                    + (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true),
                'ORDER'  => 'name',
            ]) as $row
        ) {
            $status = (int) ($row['last_rbac_status'] ?? 0);
            $report = json_decode((string) ($row['last_rbac_report'] ?? ''), true);
            $report = is_array($report) ? $report : null;
            $rows[] = [
                'id'           => (int) $row['id'],
                'name'         => (string) $row['name'],
                'is_active'    => (bool) $row['is_active'],
                'date'         => (string) ($row['last_rbac_date'] ?? ''),
                'status'       => $status,
                'status_label' => Connection::statusLabel($status),
                'status_color' => $colors[$status] ?? 'secondary',
                'message'      => $report !== null ? Connection::portainerAccessMessage($report) : '',
                'forbidden'    => PortainerAccessReader::forbidden($report),
                'token_role'   => (string) ($report['token_role'] ?? ''),
                'auth_method'  => (int) ($report['auth_method'] ?? 0),
            ];
        }

        return $rows;
    }

    /**
     * Utilisateurs Portainer des entités actives, rapprochés de GLPI, filtrés, du plus grave au
     * moins grave.
     *
     * @return array{users: list<array<string, mixed>>, counts: array<string, int>,
     *     connections: list<array<string, mixed>>}
     */
    public static function overview(string $filter = ''): array
    {
        $connections = self::connectionRows();
        $names = [];
        foreach ($connections as $connection) {
            $names[$connection['id']] = $connection['name'];
        }
        $counts = [
            'users' => 0, 'admins' => 0, 'local' => 0, 'idle_tokens' => 0, 'unmatched' => 0, 'disabled' => 0,
            'connections' => count($connections),
            'connections_read' => count(array_filter(
                $connections,
                static fn (array $c): bool => $c['date'] !== ''
            )),
        ] + array_fill_keys(RbacMapper::SEVERITIES, 0);

        $rows = self::rows();
        $glpi = self::glpiUsers(array_column($rows, 'username'));
        $users = [];
        foreach ($rows as $row) {
            $user = self::describe($row, $names, $glpi[strtolower((string) $row['username'])] ?? null);
            $counts['users']++;
            $counts['admins'] += $user['role'] === Mapper::ROLE_ADMIN ? 1 : 0;
            $counts['local'] += $user['is_local'] ? 1 : 0;
            $counts['idle_tokens'] += $user['tokens_idle'];
            $counts['unmatched'] += in_array(Mapper::NO_GLPI_USER, $user['findings'], true) ? 1 : 0;
            $counts['disabled'] += in_array(Mapper::GLPI_DISABLED, $user['findings'], true) ? 1 : 0;
            if ($user['severity'] !== '') {
                $counts[$user['severity']]++;
            }
            if (!self::kept($user['severity'], $user['findings'], $filter)) {
                continue;
            }
            $users[] = $user;
        }
        usort(
            $users,
            static fn (array $a, array $b): int => [RbacMapper::rank($a['severity']), $a['username']]
                <=> [RbacMapper::rank($b['severity']), $b['username']]
        );

        return ['users' => $users, 'counts' => $counts, 'connections' => $connections];
    }

    /**
     * Lignes brutes des entités actives.
     *
     * @return list<array<string, mixed>>
     */
    public static function rows(): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request([
                'FROM'  => self::TABLE,
                'WHERE' => (new DbUtils())->getEntitiesRestrictCriteria(self::TABLE),
                'ORDER' => ['plugin_dockerinventory_connections_id', 'username'],
            ]) as $row
        ) {
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * Ligne d'affichage : écarts lus dans Portainer, plus ceux du rapprochement avec GLPI.
     *
     * @param array<string, mixed> $row
     * @param array<int, string> $names Noms des connexions par identifiant.
     * @param array{id: int, name: string, url: string, active: bool}|null $glpiUser
     * @return array<string, mixed>
     */
    public static function describe(array $row, array $names, ?array $glpiUser): array
    {
        $findings = self::codes((string) $row['findings']);
        $findings[] = $glpiUser === null ? Mapper::NO_GLPI_USER : '';
        $findings[] = $glpiUser !== null && !$glpiUser['active'] ? Mapper::GLPI_DISABLED : '';
        $findings = Mapper::sorted(array_values(array_filter($findings)));
        $teams = json_decode((string) $row['teams'], true);
        $environments = json_decode((string) $row['environments'], true);

        return [
            'id'                 => (int) $row['id'],
            'entities_id'        => (int) $row['entities_id'],
            'connections_id'     => (int) $row['plugin_dockerinventory_connections_id'],
            'server'             => $names[(int) $row['plugin_dockerinventory_connections_id']] ?? '',
            'portainer_id'       => (int) $row['portainer_id'],
            'username'           => (string) $row['username'],
            'role'               => (string) $row['role'],
            'is_initial_admin'   => (bool) $row['is_initial_admin'],
            'is_local'           => (bool) $row['is_local'],
            'teams'              => is_array($teams) ? $teams : [],
            'environments'       => is_array($environments) ? $environments : [],
            'environments_count' => (int) $row['environments_count'],
            'tokens'             => (int) $row['tokens'],
            'tokens_idle'        => (int) $row['tokens_idle'],
            'token_last_used'    => (string) ($row['token_last_used'] ?? ''),
            'findings'           => $findings,
            'severity'           => Mapper::worst($findings),
            'glpi_user'          => $glpiUser,
        ];
    }

    /**
     * Utilisateurs de GLPI qui portent ces noms (identifiant) ou ces adresses de courriel, par nom
     * en minuscules, supprimés et désactivés compris (signalés : la personne est partie).
     *
     * @param list<string> $names
     * @return array<string, array{id: int, name: string, url: string, active: bool}>
     */
    public static function glpiUsers(array $names): array
    {
        global $DB;

        $names = array_values(array_unique(array_filter(array_map('strtolower', $names))));
        if ($names === []) {
            return [];
        }
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        $users = [];
        $fields = ['id', 'name', 'realname', 'firstname', 'is_active', 'is_deleted', 'end_date'];
        foreach (
            $DB->request([
                'SELECT' => $fields,
                'FROM'   => User::getTable(),
                'WHERE'  => ['name' => $names],
                'ORDER'  => ['is_deleted', 'id'],
            ]) as $row
        ) {
            $users[strtolower((string) $row['name'])] ??= self::userEntry($row, $now);
        }
        $table = User::getTable();
        foreach (
            $DB->request([
                'SELECT'     => array_merge(
                    ['glpi_useremails.email'],
                    array_map(static fn (string $field): string => $table . '.' . $field, $fields)
                ),
                'FROM'       => 'glpi_useremails',
                'INNER JOIN' => [$table => ['ON' => ['glpi_useremails' => 'users_id', $table => 'id']]],
                'WHERE'      => ['glpi_useremails.email' => $names],
                'ORDER'      => [$table . '.is_deleted', $table . '.id'],
            ]) as $row
        ) {
            $users[strtolower((string) $row['email'])] ??= self::userEntry($row, $now);
        }

        return $users;
    }

    /**
     * Une ligne passe-t-elle le filtre ? Sans filtre, les comptes sans écart sont cachés.
     *
     * @param list<string> $findings
     */
    private static function kept(string $severity, array $findings, string $filter): bool
    {
        if ($filter === AccessReview::FILTER_ALL) {
            return true;
        }
        if ($filter !== '') {
            return $severity === $filter;
        }

        return $findings !== [];
    }

    /**
     * @param array<string, mixed> $row
     * @return array{id: int, name: string, url: string, active: bool}
     */
    private static function userEntry(array $row, string $now): array
    {
        $id = (int) $row['id'];
        $ended = !empty($row['end_date']) && (string) $row['end_date'] < $now;

        return [
            'id'     => $id,
            'name'   => formatUserName(
                $id,
                (string) $row['name'],
                (string) $row['realname'],
                (string) $row['firstname']
            ),
            'url'    => User::getFormURLWithID($id),
            'active' => (bool) $row['is_active'] && !(bool) $row['is_deleted'] && !$ended,
        ];
    }

    /**
     * @return list<string>
     */
    private static function codes(string $value): array
    {
        return $value === '' ? [] : array_values(array_filter(explode(',', $value)));
    }
}

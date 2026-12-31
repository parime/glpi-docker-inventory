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
use GlpiPlugin\Dockerinventory\Compat\ReAuthentication;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacReader;
use User;

/**
 * Sous-page « Accès et activité » de l'entrée Parc > Inventaire Docker : revue des droits des
 * clusters Kubernetes (#90), lue sur clic (RbacReader) et gardée dans deux tables, une ligne par
 * liaison et par sujet, un compte rendu par compte de service lié ou porteur d'un jeton longue
 * durée. La revue Portainer (#81, PortainerAccess) est un écran rangé sous le même onglet. Les
 * sujets de type utilisateur sont rapprochés des utilisateurs de GLPI (identifiant ou adresse de
 * courriel) pour la revue des accès (ISO 27001, A.5.18 revue des droits, A.8.2 droits d'accès
 * privilégiés).
 * Le plugin constate ; rien n'est modifié dans les clusters.
 */
class AccessReview extends CommonGLPI
{
    public const BINDINGS_TABLE = 'glpi_plugin_dockerinventory_rbacbindings';
    public const ACCOUNTS_TABLE = 'glpi_plugin_dockerinventory_rbacaccounts';

    /** Filtre : tout, liaisons par défaut de Kubernetes et rôles limités compris. */
    public const FILTER_ALL = 'all';

    public static function getTypeName($nb = 0)
    {
        return __('Accès et activité', 'dockerinventory');
    }

    /**
     * @return string
     */
    public static function getIcon()
    {
        return 'ti ti-user-shield';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_ACCESS;
    }

    /**
     * Filtre valide : vide (à revoir), gravité ou « all ».
     */
    public static function filter(string $requested): string
    {
        return $requested === self::FILTER_ALL || in_array($requested, RbacMapper::SEVERITIES, true) ? $requested : '';
    }

    /**
     * Gravités : libellé, couleur, icône (mêmes couleurs que la configuration à risque).
     *
     * @return array<string, array{label: string, color: string, icon: string}>
     */
    public static function severityInfos(): array
    {
        return [
            RbacMapper::SEVERITY_CRITICAL => [
                'label' => __('Critique', 'dockerinventory'),
                'color' => 'danger',
                'icon'  => 'ti ti-alert-octagon',
            ],
            RbacMapper::SEVERITY_HIGH => [
                'label' => __('Haute', 'dockerinventory'),
                'color' => 'orange',
                'icon'  => 'ti ti-alert-triangle',
            ],
            RbacMapper::SEVERITY_MEDIUM => [
                'label' => __('Moyenne', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-alert-circle',
            ],
            RbacMapper::SEVERITY_LOW => [
                'label' => __('Basse', 'dockerinventory'),
                'color' => 'info',
                'icon'  => 'ti ti-info-circle',
            ],
        ];
    }

    /**
     * Niveaux de privilège d'un rôle.
     *
     * @return array<string, array{label: string, color: string, icon: string, help: string}>
     */
    public static function levelInfos(): array
    {
        return [
            RbacMapper::LEVEL_CLUSTER_ADMIN => [
                'label' => __('Administrateur du cluster', 'dockerinventory'),
                'color' => 'danger',
                'icon'  => 'ti ti-crown',
                'help'  => __(
                    'Toute action sur toute ressource (cluster-admin ou règle « * » sur « * »).',
                    'dockerinventory'
                ),
            ],
            RbacMapper::LEVEL_PRIVILEGED => [
                'label' => __('À privilèges', 'dockerinventory'),
                'color' => 'orange',
                'icon'  => 'ti ti-key',
                'help'  => __(
                    'Joker, lecture des secrets, exécution dans les pods, création de charges ou escalade.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::LEVEL_LIMITED => [
                'label' => __('Limité', 'dockerinventory'),
                'color' => 'success',
                'icon'  => 'ti ti-lock',
                'help'  => __(
                    'Aucun des pouvoirs relevés : rôle à vérifier seulement s’il est inattendu.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::LEVEL_UNKNOWN => [
                'label' => __('Inconnu', 'dockerinventory'),
                'color' => 'secondary',
                'icon'  => 'ti ti-help',
                'help'  => __(
                    'Rôle introuvable ou liste des rôles non lue par le compte du plugin.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * Pouvoirs relevés dans les règles d'un rôle.
     *
     * @return array<string, array{label: string, help: string}>
     */
    public static function powerInfos(): array
    {
        return [
            RbacMapper::POWER_ALL => [
                'label' => __('tout', 'dockerinventory'),
                'help'  => __(
                    'Tous les verbes sur toutes les ressources de tous les groupes d’API.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::POWER_WILDCARD => [
                'label' => __('joker', 'dockerinventory'),
                'help'  => __('« * » dans les verbes ou les ressources : accès trop large.', 'dockerinventory'),
            ],
            RbacMapper::POWER_SECRETS => [
                'label' => __('secrets', 'dockerinventory'),
                'help'  => __('Lecture des secrets : donne les jetons des comptes de service.', 'dockerinventory'),
            ],
            RbacMapper::POWER_EXEC => [
                'label' => __('exec', 'dockerinventory'),
                'help'  => __('Exécution de commandes dans les pods (exec, attach, port-forward).', 'dockerinventory'),
            ],
            RbacMapper::POWER_WORKLOADS => [
                'label' => __('charges', 'dockerinventory'),
                'help'  => __(
                    'Création de pods ou de charges : exécution sous n’importe quel compte du namespace.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::POWER_ESCALATE => [
                'label' => __('escalade', 'dockerinventory'),
                'help'  => __(
                    'Verbes bind, escalate ou impersonate, ou écriture des rôles et liaisons.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * Sortes de sujets.
     *
     * @return array<string, array{label: string, icon: string}>
     */
    public static function subjectInfos(): array
    {
        return [
            RbacMapper::SUBJECT_USER => [
                'label' => __('Utilisateur', 'dockerinventory'),
                'icon'  => 'ti ti-user',
            ],
            RbacMapper::SUBJECT_GROUP => [
                'label' => __('Groupe', 'dockerinventory'),
                'icon'  => 'ti ti-users',
            ],
            RbacMapper::SUBJECT_SERVICE_ACCOUNT => [
                'label' => __('Compte de service', 'dockerinventory'),
                'icon'  => 'ti ti-robot',
            ],
        ];
    }

    /**
     * Écarts : libellé, explication, correction conseillée.
     *
     * @return array<string, array{label: string, help: string, fix: string, icon: string}>
     */
    public static function infos(): array
    {
        return [
            RbacMapper::SA_CLUSTER_ADMIN => [
                'label' => __('Compte de service administrateur du cluster', 'dockerinventory'),
                'icon'  => 'ti ti-crown',
                'help'  => __(
                    'Un programme a tous les droits sur tout le cluster : son jeton vaut le cluster.',
                    'dockerinventory'
                ),
                'fix'   => __('Remplacer cluster-admin par un rôle limité aux ressources utiles.', 'dockerinventory'),
            ],
            RbacMapper::SA_PRIVILEGED => [
                'label' => __('Compte de service à privilèges', 'dockerinventory'),
                'icon'  => 'ti ti-key',
                'help'  => __(
                    'Le compte peut lire des secrets, exécuter dans des pods ou escalader.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Vérifier que chaque pouvoir est nécessaire ; sinon restreindre le rôle.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::USER_CLUSTER_ADMIN => [
                'label' => __('Utilisateur ou groupe administrateur du cluster', 'dockerinventory'),
                'icon'  => 'ti ti-user-exclamation',
                'help'  => __(
                    'Un accès super-utilisateur accordé en dehors des liaisons par défaut.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Confirmer que la personne est connue et toujours en poste ; sinon retirer.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::BROAD_SUBJECT => [
                'label' => __('Sujet trop large', 'dockerinventory'),
                'icon'  => 'ti ti-world',
                'help'  => __(
                    'Tous les utilisateurs authentifiés, anonymes ou tous les comptes de service reçoivent le rôle.',
                    'dockerinventory'
                ),
                'fix'   => __('Lier le rôle à des sujets nommés.', 'dockerinventory'),
            ],
            RbacMapper::UNKNOWN_SUBJECT => [
                'label' => __('Sujet inconnu', 'dockerinventory'),
                'icon'  => 'ti ti-user-question',
                'help'  => __('La liaison vise un compte de service qui n’existe pas (ou plus).', 'dockerinventory'),
                'fix'   => __(
                    'Supprimer la liaison orpheline : un compte recréé du même nom hériterait du rôle.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::DEFAULT_ACCOUNT => [
                'label' => __('Compte de service par défaut avec droits', 'dockerinventory'),
                'icon'  => 'ti ti-user-cog',
                'help'  => __(
                    'Le compte « default » sert à tout pod qui n’en nomme pas : chacun reçoit ces droits.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Créer un compte de service dédié à l’application et retirer la liaison du compte « default ».',
                    'dockerinventory'
                ),
            ],
            RbacMapper::MISSING_ROLE => [
                'label' => __('Rôle introuvable', 'dockerinventory'),
                'icon'  => 'ti ti-link-off',
                'help'  => __(
                    'La liaison vise un rôle qui n’existe pas : sans effet, mais trompeuse.',
                    'dockerinventory'
                ),
                'fix'   => __('Supprimer la liaison ou recréer le rôle voulu.', 'dockerinventory'),
            ],
            RbacMapper::LONG_LIVED_TOKEN => [
                'label' => __('Jeton longue durée', 'dockerinventory'),
                'icon'  => 'ti ti-clock-exclamation',
                'help'  => __(
                    'Le compte référence un secret de type jeton (champ secrets) : ce jeton ne périme jamais.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Préférer des jetons courts (TokenRequest) ; supprimer les secrets inutiles.',
                    'dockerinventory'
                ),
            ],
            RbacMapper::AUTOMOUNT => [
                'label' => __('Jeton monté d’office', 'dockerinventory'),
                'icon'  => 'ti ti-plug',
                'help'  => __(
                    'Les pods de ce compte à privilèges reçoivent son jeton sans le demander.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Mettre automountServiceAccountToken à false si les pods n’appellent pas l’API.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * Connexions Kubernetes des entités actives avec leur dernière lecture des droits.
     *
     * @return list<array<string, mixed>>
     */
    public static function clusterRows(): array
    {
        global $DB;

        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'name', 'is_active', 'last_rbac_date', 'last_rbac_status', 'last_rbac_report',
                ],
                'FROM'   => Connection::getTable(),
                'WHERE'  => ['type' => Connection::TYPE_KUBERNETES]
                    + (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true),
                'ORDER'  => 'name',
            ]) as $row
        ) {
            $status = (int) ($row['last_rbac_status'] ?? 0);
            $report = json_decode((string) ($row['last_rbac_report'] ?? ''), true);
            $rows[] = [
                'id'           => (int) $row['id'],
                'name'         => (string) $row['name'],
                'is_active'    => (bool) $row['is_active'],
                'date'         => (string) ($row['last_rbac_date'] ?? ''),
                'status'       => $status,
                'status_label' => Connection::statusLabel($status),
                'status_color' => Connection::statusColor($status),
                'report'       => is_array($report) ? $report : null,
                'message'      => is_array($report) ? Connection::rbacMessage($report) : '',
                // Listes refusées au compte du plugin (403) : nommées dans l'écran, pas un simple échec.
                'forbidden'    => RbacReader::forbidden(is_array($report) ? $report : null),
            ];
        }

        return $rows;
    }

    /**
     * Liaisons et comptes de service des entités actives, filtrés, du plus grave au moins grave.
     *
     * @return array{bindings: list<array<string, mixed>>, accounts: list<array<string, mixed>>,
     *     counts: array<string, int>, clusters: list<array<string, mixed>>}
     */
    public static function overview(string $filter = ''): array
    {
        global $DB;

        $clusters = self::clusterRows();
        $names = [];
        foreach ($clusters as $cluster) {
            $names[$cluster['id']] = $cluster['name'];
        }
        $counts = [
            'bindings' => 0, 'defaults' => 0, 'privileged' => 0, 'cluster_admin_accounts' => 0,
            'unknown_subjects' => 0, 'accounts' => 0, 'long_lived_tokens' => 0, 'users' => 0, 'users_unmatched' => 0,
            'clusters' => count($clusters),
            'clusters_read' => count(array_filter($clusters, static fn (array $c): bool => $c['date'] !== '')),
        ] + array_fill_keys(RbacMapper::SEVERITIES, 0);

        $bindings = [];
        $userNames = [];
        foreach (
            $DB->request([
                'FROM'  => self::BINDINGS_TABLE,
                'WHERE' => (new DbUtils())->getEntitiesRestrictCriteria(self::BINDINGS_TABLE),
                'ORDER' => ['binding_kind', 'binding_namespace', 'binding_name', 'subject_kind', 'subject_name'],
            ]) as $row
        ) {
            $binding = self::describeBinding($row, $names);
            $counts['bindings']++;
            $counts['defaults'] += $binding['is_default'] ? 1 : 0;
            $privileged = in_array(
                $binding['role_level'],
                [RbacMapper::LEVEL_CLUSTER_ADMIN, RbacMapper::LEVEL_PRIVILEGED],
                true
            );
            $counts['privileged'] += !$binding['is_default'] && $privileged ? 1 : 0;
            $findings = $binding['findings'];
            $counts['cluster_admin_accounts'] += in_array(RbacMapper::SA_CLUSTER_ADMIN, $findings, true) ? 1 : 0;
            $counts['unknown_subjects'] += in_array(RbacMapper::UNKNOWN_SUBJECT, $findings, true) ? 1 : 0;
            if ($binding['severity'] !== '') {
                $counts[$binding['severity']]++;
            }
            $quiet = $binding['is_default'] || (!$privileged && $findings === []);
            if (!self::kept($binding['severity'], $quiet, $filter)) {
                continue;
            }
            if ($binding['subject_kind'] === RbacMapper::SUBJECT_USER) {
                $userNames[] = $binding['subject_name'];
            }
            $bindings[] = $binding;
        }
        $users = self::glpiUsers($userNames);
        foreach ($bindings as $i => $binding) {
            if ($binding['subject_kind'] !== RbacMapper::SUBJECT_USER || $binding['is_default']) {
                continue;
            }
            $bindings[$i]['glpi_user'] = $users[strtolower($binding['subject_name'])] ?? null;
        }
        foreach (array_unique(array_map('strtolower', $userNames)) as $name) {
            $counts['users']++;
            $counts['users_unmatched'] += isset($users[$name]) ? 0 : 1;
        }

        $accounts = [];
        foreach (
            $DB->request([
                'FROM'  => self::ACCOUNTS_TABLE,
                'WHERE' => (new DbUtils())->getEntitiesRestrictCriteria(self::ACCOUNTS_TABLE),
                'ORDER' => ['namespace', 'name'],
            ]) as $row
        ) {
            $account = self::describeAccount($row, $names);
            $counts['accounts']++;
            $token = in_array(RbacMapper::LONG_LIVED_TOKEN, $account['findings'], true);
            $counts['long_lived_tokens'] += $token ? 1 : 0;
            if ($account['severity'] !== '') {
                $counts[$account['severity']]++;
            }
            if (!self::kept($account['severity'], false, $filter)) {
                continue;
            }
            $accounts[] = $account;
        }

        $byRank = static fn (array $a, array $b): int => [RbacMapper::rank($a['severity']), $a['level_rank']]
            <=> [RbacMapper::rank($b['severity']), $b['level_rank']];
        usort($bindings, $byRank);
        usort($accounts, $byRank);

        return ['bindings' => $bindings, 'accounts' => $accounts, 'counts' => $counts, 'clusters' => $clusters];
    }

    /**
     * Une ligne passe-t-elle le filtre ? Sans filtre, les lignes « sans intérêt » (liaison par défaut
     * de Kubernetes, rôle limité sans écart) sont cachées.
     */
    private static function kept(string $severity, bool $quiet, string $filter): bool
    {
        if ($filter === self::FILTER_ALL) {
            return true;
        }
        if ($filter !== '') {
            return $severity === $filter;
        }

        return !$quiet;
    }

    /**
     * @param array<string, mixed> $row
     * @param array<int, string> $names Noms des connexions par identifiant.
     * @return array<string, mixed>
     */
    public static function describeBinding(array $row, array $names): array
    {
        $level = (string) $row['role_level'];
        $findings = self::codes((string) $row['findings']);

        return [
            'id'                => (int) $row['id'],
            'entities_id'       => (int) $row['entities_id'],
            'connections_id'    => (int) $row['plugin_dockerinventory_connections_id'],
            'cluster'           => $names[(int) $row['plugin_dockerinventory_connections_id']] ?? '',
            'binding_kind'      => (string) $row['binding_kind'],
            'binding_namespace' => (string) $row['binding_namespace'],
            'binding_name'      => (string) $row['binding_name'],
            'role_kind'         => (string) $row['role_kind'],
            'role_name'         => (string) $row['role_name'],
            'role_level'        => $level,
            'level_rank'        => (int) array_search($level, RbacMapper::LEVELS, true),
            'role_powers'       => self::codes((string) $row['role_powers']),
            'subject_kind'      => (string) $row['subject_kind'],
            'subject_name'      => (string) $row['subject_name'],
            'subject_namespace' => (string) $row['subject_namespace'],
            'is_default'        => (bool) $row['is_default'],
            'subject_known'     => (int) $row['subject_known'],
            'findings'          => $findings,
            'severity'          => (string) $row['severity'],
            'glpi_user'         => null,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @param array<int, string> $names
     * @return array<string, mixed>
     */
    public static function describeAccount(array $row, array $names): array
    {
        $level = (string) $row['level'];

        return [
            'id'             => (int) $row['id'],
            'entities_id'    => (int) $row['entities_id'],
            'connections_id' => (int) $row['plugin_dockerinventory_connections_id'],
            'cluster'        => $names[(int) $row['plugin_dockerinventory_connections_id']] ?? '',
            'namespace'      => (string) $row['namespace'],
            'name'           => (string) $row['name'],
            'automount'      => (int) $row['automount'] === -1 ? null : (bool) $row['automount'],
            'legacy_secrets' => (int) $row['legacy_secrets'],
            'level'          => $level,
            'level_rank'     => (int) array_search($level, RbacMapper::LEVELS, true),
            'bindings'       => (int) $row['bindings'],
            'is_default'     => (bool) $row['is_default'],
            'findings'       => self::codes((string) $row['findings']),
            'severity'       => (string) $row['severity'],
        ];
    }

    /**
     * Utilisateurs de GLPI qui portent ces noms (identifiant) ou ces adresses de courriel, par nom
     * en minuscules. Les comptes GLPI supprimés ne comptent pas (la personne est partie).
     *
     * @param list<string> $names
     * @return array<string, array{id: int, name: string, url: string}>
     */
    public static function glpiUsers(array $names): array
    {
        global $DB;

        $names = array_values(array_unique(array_filter(array_map('strtolower', $names))));
        if ($names === []) {
            return [];
        }
        $users = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'name', 'realname', 'firstname'],
                'FROM'   => User::getTable(),
                'WHERE'  => ['name' => $names, 'is_deleted' => 0],
            ]) as $row
        ) {
            $users[strtolower((string) $row['name'])] = self::userEntry($row);
        }
        foreach (
            $DB->request([
                'SELECT'     => [
                    'glpi_useremails.email', 'glpi_users.id', 'glpi_users.name', 'glpi_users.realname',
                    'glpi_users.firstname',
                ],
                'FROM'       => 'glpi_useremails',
                'INNER JOIN' => [
                    User::getTable() => ['ON' => ['glpi_useremails' => 'users_id', User::getTable() => 'id']],
                ],
                'WHERE'      => ['glpi_useremails.email' => $names, 'glpi_users.is_deleted' => 0],
            ]) as $row
        ) {
            $users[strtolower((string) $row['email'])] ??= self::userEntry($row);
        }

        return $users;
    }

    /**
     * @param array<string, mixed> $row
     * @return array{id: int, name: string, url: string}
     */
    private static function userEntry(array $row): array
    {
        $id = (int) $row['id'];

        return [
            'id'   => $id,
            'name' => formatUserName($id, (string) $row['name'], (string) $row['realname'], (string) $row['firstname']),
            'url'  => self::userUrl($id),
        ];
    }

    /**
     * Adresse de la fiche d'un utilisateur de GLPI, vide si l'utilisateur connecté ne peut pas la lire.
     */
    public static function userUrl(int $id): string
    {
        return ReAuthentication::canReadUser(new User(), $id) ? User::getFormURLWithID($id) : '';
    }

    /**
     * @return list<string>
     */
    private static function codes(string $value): array
    {
        return $value === '' ? [] : array_values(array_filter(explode(',', $value)));
    }
}

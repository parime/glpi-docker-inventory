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

use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\Connection;

/**
 * Lecture des droits d'un cluster Kubernetes (#90), sur clic depuis Parc > Inventaire Docker >
 * Accès et activité : listes RBAC (ClusterRole, Role, ClusterRoleBinding, RoleBinding) et comptes de
 * service. Lecture seule (GET), jamais les secrets, rien n'est modifié dans le cluster. Aucun réglage
 * propre : la connexion Kubernetes existante sert, avec les droits de lecture RBAC indiqués dans le
 * guide ; une liste refusée (403) est signalée dans l'écran (voir forbidden()).
 *
 * Le résultat (RbacMapper::evaluate()) remplace les lignes précédentes de la connexion dans les
 * tables de la revue ; si aucune liste de liaisons n'a pu être lue, les lignes précédentes sont
 * gardées (une perte de droits ne vide jamais la revue). Compte rendu enregistré sur la connexion
 * (last_rbac_date, last_rbac_status, last_rbac_report).
 *
 * @phpstan-type RbacReport array{status: int, requests: int,
 *     counts: array{bindings: int, defaults: int, privileged: int, cluster_admin_accounts: int,
 *     unknown_subjects: int, service_accounts: int, long_lived_tokens: int, findings: int},
 *     errors: list<array{endpoint: string, code: string}>, warnings: list<array{endpoint: string, code: string}>}
 */
final class RbacReader
{
    /** Listes lues, dans l'ordre. */
    public const LISTS = ['clusterroles', 'clusterrolebindings', 'roles', 'rolebindings', 'serviceaccounts'];

    /** @var \Closure(Connection): KubernetesClient */
    private \Closure $clientFactory;

    private bool $rateLimited = false;

    /**
     * @param (\Closure(Connection): KubernetesClient)|null $clientFactory
     */
    public function __construct(?\Closure $clientFactory = null)
    {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): KubernetesClient
            => $connection->getKubernetesClient();
    }

    /**
     * @return RbacReport
     */
    public function read(Connection $connection): array
    {
        global $DB;

        $this->rateLimited = false;
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        $report = [
            'status'       => Connection::STATUS_OK,
            'requests'     => 0,
            'counts'       => [
                'bindings' => 0, 'defaults' => 0, 'privileged' => 0, 'cluster_admin_accounts' => 0,
                'unknown_subjects' => 0, 'service_accounts' => 0, 'long_lived_tokens' => 0, 'findings' => 0,
            ],
            'errors'       => [],
            'warnings'     => [],
        ];
        $client = ($this->clientFactory)($connection);
        $lists = [];
        foreach (self::LISTS as $resource) {
            $lists[$resource] = $this->list($client, $resource, $report);
        }
        $report['requests'] = $client->requests();

        $bindingsRead = $lists['clusterrolebindings'] !== null || $lists['rolebindings'] !== null;
        if ($bindingsRead) {
            $review = RbacMapper::evaluate($lists);
            $this->store($connection, $review, $now);
            $report['counts'] = self::counts($review);
        }
        if ($report['errors'] !== []) {
            $report['status'] = $bindingsRead ? Connection::STATUS_PARTIAL : Connection::STATUS_ERROR;
        } elseif (!$bindingsRead) {
            // Les deux listes de liaisons refusées : rien à revoir, la revue précédente est gardée.
            $report['status'] = Connection::STATUS_ERROR;
            $report['errors'][] = ['endpoint' => 'clusterrolebindings', 'code' => KubernetesException::FORBIDDEN];
        } elseif ($report['warnings'] !== []) {
            $report['status'] = Connection::STATUS_WARNING;
        }

        $DB->update(Connection::getTable(), [
            'last_rbac_date'   => $now,
            'last_rbac_status' => $report['status'],
            'last_rbac_report' => (string) json_encode($report),
        ], ['id' => (int) $connection->getID()]);
        $connection->getFromDB((int) $connection->getID());

        return $report;
    }

    /**
     * Compteurs du compte rendu, à partir de la revue.
     *
     * @param array{bindings: list<array<string, mixed>>, service_accounts: list<array<string, mixed>>} $review
     * @return array{bindings: int, defaults: int, privileged: int, cluster_admin_accounts: int,
     *     unknown_subjects: int, service_accounts: int, long_lived_tokens: int, findings: int}
     */
    public static function counts(array $review): array
    {
        $counts = [
            'bindings' => 0, 'defaults' => 0, 'privileged' => 0, 'cluster_admin_accounts' => 0,
            'unknown_subjects' => 0, 'service_accounts' => 0, 'long_lived_tokens' => 0, 'findings' => 0,
        ];
        foreach ($review['bindings'] as $binding) {
            $counts['bindings']++;
            $counts['defaults'] += $binding['is_default'] ? 1 : 0;
            $privileged = in_array(
                $binding['role_level'],
                [RbacMapper::LEVEL_CLUSTER_ADMIN, RbacMapper::LEVEL_PRIVILEGED],
                true
            );
            if (!$binding['is_default'] && $privileged) {
                $counts['privileged']++;
            }
            $findings = $binding['findings'];
            $counts['cluster_admin_accounts'] += in_array(RbacMapper::SA_CLUSTER_ADMIN, $findings, true) ? 1 : 0;
            $counts['unknown_subjects'] += in_array(RbacMapper::UNKNOWN_SUBJECT, $findings, true) ? 1 : 0;
            $counts['findings'] += $findings !== [] ? 1 : 0;
        }
        foreach ($review['service_accounts'] as $account) {
            $counts['service_accounts']++;
            $token = in_array(RbacMapper::LONG_LIVED_TOKEN, $account['findings'], true);
            $counts['long_lived_tokens'] += $token ? 1 : 0;
            $counts['findings'] += $account['findings'] !== [] ? 1 : 0;
        }

        return $counts;
    }

    /**
     * Listes que le compte du plugin n'a pas le droit de lire (403), d'après un compte rendu : la page
     * les nomme et donne la règle à ajouter au ClusterRole au lieu d'un simple échec.
     *
     * @param array<string, mixed>|null $report
     * @param list<string> $lists Listes concernées (par défaut celles de la revue des droits).
     * @return list<string>
     */
    public static function forbidden(?array $report, array $lists = self::LISTS): array
    {
        $forbidden = [];
        $entries = array_merge(
            is_array($report['warnings'] ?? null) ? $report['warnings'] : [],
            is_array($report['errors'] ?? null) ? $report['errors'] : []
        );
        foreach ($entries as $entry) {
            $code = is_array($entry) ? (string) ($entry['code'] ?? '') : '';
            $endpoint = is_array($entry) ? (string) ($entry['endpoint'] ?? '') : '';
            $denied = in_array($code, [KubernetesImporter::WARNING_FORBIDDEN, KubernetesException::FORBIDDEN], true);
            if ($denied && in_array($endpoint, $lists, true) && !in_array($endpoint, $forbidden, true)) {
                $forbidden[] = $endpoint;
            }
        }

        return $forbidden;
    }

    /**
     * Liste complète, ou null si elle n'a pu être lue (refus, erreur, limite).
     *
     * @param key-of<KubernetesClient::RBAC_RESOURCES> $resource
     * @param RbacReport $report
     * @return list<array<string, mixed>>|null
     */
    private function list(KubernetesClient $client, string $resource, array &$report): ?array
    {
        if ($this->rateLimited) {
            return null;
        }
        try {
            $page = $client->list($resource);
        } catch (KubernetesException $e) {
            if ($e->getMessage() === KubernetesException::FORBIDDEN) {
                $report['warnings'][] = ['endpoint' => $resource, 'code' => KubernetesImporter::WARNING_FORBIDDEN];
            } else {
                $report['errors'][] = ['endpoint' => $resource, 'code' => $e->getMessage()];
                $this->rateLimited = $e->getMessage() === KubernetesException::RATE_LIMITED;
            }

            return null;
        }
        if (!$page['complete']) {
            // Liste trop longue : lue en partie, le reste attend la lecture suivante.
            $report['warnings'][] = ['endpoint' => $resource, 'code' => KubernetesImporter::WARNING_INCOMPLETE];
        }

        return $page['items'];
    }

    /**
     * Remplace les lignes de la connexion par la revue.
     *
     * @param array{bindings: list<array<string, mixed>>, service_accounts: list<array<string, mixed>>} $review
     */
    private function store(Connection $connection, array $review, string $now): void
    {
        global $DB;

        $connectionId = (int) $connection->getID();
        $entityId = (int) ($connection->fields['entities_id'] ?? 0);
        $where = ['plugin_dockerinventory_connections_id' => $connectionId];
        $DB->delete(AccessReview::BINDINGS_TABLE, $where);
        $DB->delete(AccessReview::ACCOUNTS_TABLE, $where);
        foreach ($review['bindings'] as $binding) {
            $DB->insert(AccessReview::BINDINGS_TABLE, [
                'entities_id'                           => $entityId,
                'plugin_dockerinventory_connections_id' => $connectionId,
                'binding_kind'                          => (string) $binding['binding_kind'],
                'binding_namespace'                     => (string) $binding['binding_namespace'],
                'binding_name'                          => (string) $binding['binding_name'],
                'role_kind'                             => (string) $binding['role_kind'],
                'role_name'                             => (string) $binding['role_name'],
                'role_level'                            => (string) $binding['role_level'],
                'role_powers'                           => implode(',', $binding['role_powers']),
                'subject_kind'                          => (string) $binding['subject_kind'],
                'subject_name'                          => (string) $binding['subject_name'],
                'subject_namespace'                     => (string) $binding['subject_namespace'],
                'is_default'                            => $binding['is_default'] ? 1 : 0,
                'subject_known'                         => (int) $binding['subject_known'],
                'findings'                              => implode(',', $binding['findings']),
                'severity'                              => (string) $binding['severity'],
                'date_creation'                         => $now,
            ]);
        }
        foreach ($review['service_accounts'] as $account) {
            $DB->insert(AccessReview::ACCOUNTS_TABLE, [
                'entities_id'                           => $entityId,
                'plugin_dockerinventory_connections_id' => $connectionId,
                'namespace'                             => (string) $account['namespace'],
                'name'                                  => (string) $account['name'],
                'automount'                             => $account['automount'] === null
                    ? -1 : ($account['automount'] ? 1 : 0),
                'legacy_secrets'                        => (int) $account['legacy_secrets'],
                'level'                                 => (string) $account['level'],
                'bindings'                              => (int) $account['bindings'],
                'is_default'                            => $account['is_default'] ? 1 : 0,
                'findings'                              => implode(',', $account['findings']),
                'severity'                              => (string) $account['severity'],
                'date_creation'                         => $now,
            ]);
        }
    }
}

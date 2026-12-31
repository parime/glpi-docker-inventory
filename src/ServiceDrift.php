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

use Appliance;
use ApplianceEnvironment;
use Config;
use DbUtils;
use GlpiPlugin\Dockerinventory\Agent\AgentMapper;
use GlpiPlugin\Dockerinventory\Drift\ComposeFile;
use GlpiPlugin\Dockerinventory\Drift\DriftComparator;
use GlpiPlugin\Dockerinventory\Drift\EnvironmentComparator;
use GlpiPlugin\Dockerinventory\Drift\EnvironmentRules;
use GlpiPlugin\Dockerinventory\Drift\StackDrift;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesMapper;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxMapper;

/**
 * Affichage de la dérive des services (#87), relevée à l'import de Portainer (Drift\StackDrift), et des
 * versions d'une même application selon l'environnement. Lecture seule : aucune action, aucun appel.
 *
 * @phpstan-import-type Group from EnvironmentComparator
 * @phpstan-import-type Resolved from EnvironmentRules
 */
final class ServiceDrift
{
    public const SEARCH_OPTION = 24;

    /** Colonne « Dérive » ajoutée une fois à l'affichage par défaut de la liste des services. */
    public const COLUMN_ADDED = 'drift_column_added';

    /** Service d'une source sans fichier de stack Portainer (Kubernetes, inventaire de l'agent GLPI). */
    private const NO_SOURCE = 'no_source';

    /** Service importé avant cette fonction : comparé au prochain import. */
    private const NOT_COMPARED = 'not_compared';

    /**
     * @return array<string, array{code: string, label: string, color: string, icon: string, help: string}>
     */
    public static function statusInfos(): array
    {
        return [
            DriftComparator::STATUS_DRIFT => [
                'code'  => DriftComparator::STATUS_DRIFT,
                'label' => __('Dérive', 'dockerinventory'),
                'color' => 'danger',
                'icon'  => 'ti ti-arrows-diff',
                'help'  => __('Ce qui tourne ne correspond pas au fichier de la stack.', 'dockerinventory'),
            ],
            DriftComparator::STATUS_UNVERIFIED => [
                'code'  => DriftComparator::STATUS_UNVERIFIED,
                'label' => __('Non vérifié', 'dockerinventory'),
                'color' => 'secondary',
                'icon'  => 'ti ti-help-circle',
                'help'  => __('Une valeur au moins n’a pas pu être lue : rien n’est affirmé.', 'dockerinventory'),
            ],
            DriftComparator::STATUS_OK => [
                'code'  => DriftComparator::STATUS_OK,
                'label' => __('Conforme à la stack', 'dockerinventory'),
                'color' => 'success',
                'icon'  => 'ti ti-circle-check',
                'help'  => __(
                    'Image, tag et réplicas identiques au fichier de la stack.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function fieldLabels(): array
    {
        return [
            DriftComparator::FIELD_IMAGE    => __('Image', 'dockerinventory'),
            DriftComparator::FIELD_TAG      => __('Tag', 'dockerinventory'),
            DriftComparator::FIELD_DIGEST   => __('Empreinte (digest)', 'dockerinventory'),
            DriftComparator::FIELD_REPLICAS => __('Réplicas', 'dockerinventory'),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function reasonLabels(): array
    {
        return [
            StackDrift::NOT_DECLARED       => __('Service absent du fichier de la stack.', 'dockerinventory'),
            StackDrift::NO_STACK           => __(
                'Hors de toute stack : aucun fichier à comparer.',
                'dockerinventory'
            ),
            StackDrift::EXTERNAL_STACK     => __(
                'Stack déployée hors de Portainer, qui n’en a pas le fichier.',
                'dockerinventory'
            ),
            StackDrift::FILE_FORBIDDEN     => __(
                'Le compte de la connexion n’a pas accès au fichier de cette stack dans Portainer.',
                'dockerinventory'
            ),
            StackDrift::FILE_UNREADABLE    => __(
                'Portainer n’a pas donné le fichier de la stack à la dernière lecture.',
                'dockerinventory'
            ),
            StackDrift::SEVERAL_FILES      => __(
                'Stack en plusieurs fichiers : Portainer n’en donne qu’un.',
                'dockerinventory'
            ),
            StackDrift::DEPLOYING          => __(
                'Stack en cours de déploiement pendant l’import.',
                'dockerinventory'
            ),
            ComposeFile::INVALID           => __('Fichier de la stack illisible.', 'dockerinventory'),
            ComposeFile::UNRESOLVED        => __(
                'Valeur absente du fichier, ou variable sans valeur dans Portainer.',
                'dockerinventory'
            ),
            ComposeFile::BUILT             => __(
                'Image construite depuis un Dockerfile, sans nom dans le fichier.',
                'dockerinventory'
            ),
            ComposeFile::EXTENDED          => __(
                'Valeur héritée d’un autre service ou fichier (extends).',
                'dockerinventory'
            ),
            DriftComparator::ACTUAL_UNKNOWN => __(
                'Docker ne donne pas cette valeur pour ce qui tourne.',
                'dockerinventory'
            ),
            DriftComparator::GLOBAL_IDLE   => __(
                'Service global sans tâche en cours : arrêt ou aucun nœud admissible.',
                'dockerinventory'
            ),
            DriftComparator::ONE_SHOT      => __(
                'Sans redémarrage automatique : tâche terminée ou arrêt, impossible à distinguer.',
                'dockerinventory'
            ),
            self::NO_SOURCE                => __(
                'Comparaison réservée aux stacks gérées par Portainer.',
                'dockerinventory'
            ),
            self::NOT_COMPARED             => __('Comparaison faite à la prochaine lecture.', 'dockerinventory'),
        ];
    }

    /**
     * Dérive d'un service, prête à afficher (échappée par Twig). Null pour un service retiré ou un conteneur LXC.
     *
     * @param array<string, mixed> $row Ligne de la table des services.
     * @return array{info: array<string, string>, reason: string, items: list<array<string, mixed>>}|null
     */
    public static function present(array $row): ?array
    {
        if ((bool) ($row['is_retired'] ?? false) || !array_key_exists('drift_status', $row)) {
            return null;
        }
        if (($row['kind'] ?? '') === ProxmoxMapper::KIND) {
            // Conteneur LXC (#82) : pas de stack déclarée à comparer.
            return null;
        }
        $infos = self::statusInfos();
        $reasons = self::reasonLabels();
        $detail = json_decode((string) $row['drift'], true);
        if (!is_array($detail)) {
            $hasSource = !in_array((string) $row['kind'], KubernetesMapper::workloadKinds(), true)
                && !str_starts_with((string) $row['service_uid'], AgentMapper::UID_PREFIX . ':');
            $detail = ['reason' => $hasSource ? self::NOT_COMPARED : self::NO_SOURCE, 'items' => []];
        }
        $fields = self::fieldLabels();
        $items = [];
        foreach ($detail['items'] ?? [] as $item) {
            $items[] = [
                'label'    => $fields[$item['field']] ?? $item['field'],
                'info'     => $infos[$item['status']] ?? $infos[DriftComparator::STATUS_UNVERIFIED],
                'expected' => $item['expected'],
                'actual'   => $item['actual'],
                'reason'   => $reasons[$item['reason']] ?? '',
            ];
        }

        return [
            'info'   => $infos[$row['drift_status']] ?? $infos[DriftComparator::STATUS_UNVERIFIED],
            'reason' => $reasons[$detail['reason'] ?? ''] ?? '',
            'items'  => $items,
        ];
    }

    /**
     * Services en dérive et services déclarés mais absents, pour l'en-tête de la liste des services.
     *
     * @return array{counts: array<string, int>, infos: array<string, array<string, string>>,
     *     urls: array<string, string>, missing: list<array{stack: string, services: string}>}
     */
    public static function overview(): array
    {
        global $DB;

        $counts = $urls = [];
        $entities = (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true);
        foreach (DriftComparator::STATUSES as $status) {
            $counts[$status] = countElementsInTable(
                Service::getTable(),
                ['is_retired' => 0, 'drift_status' => $status] + $entities
            );
            $urls[$status] = Service::getSearchURL() . '?' . http_build_query([
                'criteria' => [
                    ['field' => self::SEARCH_OPTION, 'searchtype' => 'equals', 'value' => $status],
                    ['link' => 'AND', 'field' => 10, 'searchtype' => 'equals', 'value' => 0],
                ],
                'reset'    => 'reset',
            ]);
        }
        $missing = [];
        $stacks = $DB->request([
            'SELECT'     => ['s.name', 's.missing_services'],
            'FROM'       => InventoryStore::STACKS_TABLE . ' AS s',
            'INNER JOIN' => [
                Connection::getTable() . ' AS c' => [
                    'ON' => ['s' => 'plugin_dockerinventory_connections_id', 'c' => 'id'],
                ],
            ],
            'WHERE'      => ['s.is_retired' => 0, 's.missing_services' => ['<>', '']]
                + (new DbUtils())->getEntitiesRestrictCriteria('c', '', '', true),
            'ORDER'      => 's.name',
        ]);
        foreach ($stacks as $stack) {
            $missing[] = ['stack' => (string) $stack['name'], 'services' => (string) $stack['missing_services']];
        }

        return ['counts' => $counts, 'infos' => self::statusInfos(), 'urls' => $urls, 'missing' => $missing];
    }

    /**
     * Applications présentes dans plusieurs environnements, prêtes à afficher.
     *
     * @param int $serviceId Seulement l'application de ce service ; 0 : toutes.
     * @return array{groups: list<array<string, mixed>>, counts: array<string, int>, unknown: int}
     *     `unknown` : services dont l'environnement n'est pas connu, donc non comparés.
     */
    public static function environments(int $serviceId = 0): array
    {
        $deployments = [];
        $unknown = 0;
        foreach (self::located() as $row) {
            if ($row['resolved']['name'] === '') {
                $unknown++;
                continue;
            }
            // Conteneur hors stack : son nom tient lieu d'application.
            $hasStack = $row['stack_name'] !== '';
            $deployments[] = [
                'id'          => (int) $row['id'],
                'entity'      => (int) $row['entities_id'],
                'application' => EnvironmentRules::baseName(
                    $hasStack ? $row['stack_name'] : $row['name'],
                    $row['resolved']
                ),
                'service'     => $hasStack ? StackDrift::shortName($row['stack_name'], $row['name']) : '',
                'environment' => $row['resolved']['name'],
                'image'       => (string) $row['image'],
                'tag'         => (string) $row['tag'],
                'digest'      => (string) $row['digest'],
            ];
        }
        $infos = self::environmentInfos();
        $counts = array_fill_keys(DriftComparator::STATUSES, 0);
        $groups = [];
        foreach (EnvironmentComparator::groups($deployments) as $group) {
            $counts[$group['status']]++;
            $ids = array_column(array_merge(...array_values($group['environments'])), 'id');
            if ($serviceId === 0 || in_array($serviceId, $ids, true)) {
                $groups[] = self::presentGroup($group, $serviceId) + ['info' => $infos[$group['status']]];
            }
        }

        return ['groups' => $groups, 'counts' => $counts, 'unknown' => $unknown];
    }

    /**
     * Page de réglage : environnement reconnu pour chaque stack, et comment.
     *
     * @param array<mixed> $draft Saisie refusée à rendre (FormDraft), vide sinon.
     * @return array{rules: string, labels: string, default_labels: list<string>,
     *     detected: list<array<string, string>>}
     */
    public static function settingsView(array $draft = []): array
    {
        $sources = [
            EnvironmentRules::SOURCE_LABEL     => __('Étiquette Docker', 'dockerinventory'),
            EnvironmentRules::SOURCE_RULE      => __('Règle ci-dessus', 'dockerinventory'),
            EnvironmentRules::SOURCE_APPLIANCE => __('Application GLPI', 'dockerinventory'),
            EnvironmentRules::SOURCE_NONE      => '',
        ];
        $detected = [];
        foreach (self::located() as $row) {
            $line = [
                'stack'       => $row['stack_name'],
                'endpoint'    => $row['endpoint_name'],
                'connection'  => (string) $row['connection_name'],
                'environment' => $row['resolved']['name'],
                'source'      => $sources[$row['resolved']['source']],
            ];
            $detected[implode("\n", $line)] = $line;
        }
        ksort($detected);
        $settings = EnvironmentRules::get();

        return [
            'rules'          => FormDraft::text(
                $draft,
                EnvironmentRules::NAME_RULES,
                EnvironmentRules::rulesText($settings['rules'])
            ),
            'labels'         => FormDraft::text(
                $draft,
                EnvironmentRules::NAME_LABELS,
                implode("\n", $settings['labels'])
            ),
            'default_labels' => EnvironmentRules::DEFAULT_LABELS,
            'detected'       => array_values($detected),
        ];
    }

    /**
     * Désinstallation : réglages et témoin de la colonne retirés.
     */
    public static function uninstallSettings(): void
    {
        EnvironmentRules::uninstall();
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::COLUMN_ADDED]);
    }

    /**
     * @return array<string, array<string, string>>
     */
    private static function environmentInfos(): array
    {
        $texts = [
            DriftComparator::STATUS_DRIFT      => [
                __('Versions différentes', 'dockerinventory'),
                __('La même application n’a pas la même version partout.', 'dockerinventory'),
            ],
            DriftComparator::STATUS_UNVERIFIED => [
                __('Non vérifié', 'dockerinventory'),
                __(
                    'Même tag mobile (latest...) ou image inconnue : rien ne prouve que la version est la même.',
                    'dockerinventory'
                ),
            ],
            DriftComparator::STATUS_OK         => [
                __('Même version', 'dockerinventory'),
                __('Même version dans tous les environnements connus.', 'dockerinventory'),
            ],
        ];
        $infos = self::statusInfos();
        foreach ($texts as $status => [$label, $help]) {
            $infos[$status] = ['label' => $label, 'help' => $help] + $infos[$status];
        }
        // Souvent voulu (la recette précède la production) : à regarder, pas une anomalie.
        $infos[DriftComparator::STATUS_DRIFT]['color'] = 'warning';

        return $infos;
    }

    /**
     * @param Group $group
     * @return array<string, mixed>
     */
    private static function presentGroup(array $group, int $currentId): array
    {
        $environments = [];
        foreach ($group['environments'] as $name => $deployments) {
            $environments[] = [
                'name'     => (string) $name,
                'services' => array_map(static fn (array $deployment): array => [
                    'url'        => Service::getFormURLWithID($deployment['id']),
                    'image'      => $deployment['image'],
                    'version'    => $deployment['tag'] !== ''
                        ? $deployment['tag'] : Version\VersionLinker::shortDigest($deployment['digest']),
                    'digest'     => $deployment['digest'],
                    'is_current' => $deployment['id'] === $currentId,
                ], $deployments),
            ];
        }

        return [
            'application'  => $group['application'],
            'service'      => $group['service'],
            'environments' => $environments,
        ];
    }

    /**
     * Services actifs des entités de la session, avec leur environnement.
     *
     * @return list<array<string, mixed>> Colonnes utiles et `resolved` (EnvironmentRules::resolve()).
     */
    private static function located(): array
    {
        global $DB;

        $rules = EnvironmentRules::get()['rules'];
        $rows = [];
        $iterator = $DB->request([
            'SELECT'    => [
                's.id', 's.name', 's.entities_id', 's.stack_name', 's.endpoint_name', 's.environment_label',
                's.image', 's.tag', 's.digest', 'c.name AS connection_name', 'e.name AS environment_name',
            ],
            'FROM'      => Service::getTable() . ' AS s',
            'LEFT JOIN' => [
                Connection::getTable() . ' AS c' => [
                    'ON' => ['s' => 'plugin_dockerinventory_connections_id', 'c' => 'id'],
                ],
                Appliance::getTable() . ' AS a' => ['ON' => ['s' => 'appliances_id', 'a' => 'id']],
                ApplianceEnvironment::getTable() . ' AS e' => [
                    'ON' => ['a' => 'applianceenvironments_id', 'e' => 'id'],
                ],
            ],
            'WHERE'     => ['s.is_retired' => 0]
                + (new DbUtils())->getEntitiesRestrictCriteria('s', '', '', true),
            'ORDER'     => ['s.stack_name', 's.name', 's.id'],
        ]);
        foreach ($iterator as $row) {
            $rows[] = $row + ['resolved' => EnvironmentRules::resolve($rules, [
                'label'      => (string) $row['environment_label'],
                'stack'      => (string) $row['stack_name'],
                'endpoint'   => (string) $row['endpoint_name'],
                'connection' => (string) $row['connection_name'],
                'appliance'  => (string) $row['environment_name'],
            ])];
        }

        return $rows;
    }
}

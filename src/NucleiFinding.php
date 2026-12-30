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

use DbUtils;
use GlpiPlugin\Dockerinventory\Compat\Base\NucleiFindingBase;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesMapper;
use GlpiPlugin\Dockerinventory\Nuclei\NucleiParser;
use GlpiPlugin\Dockerinventory\Nuclei\ServiceLinker;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use Plugin;
use Session;

/**
 * Constat Nuclei sur un service exposé (#74), lu dans un fichier importé (NucleiScan) : gravité,
 * modèle, CVE, adresse, première et dernière observation. Écran « Constats Nuclei » rangé sous
 * l'onglet Exposition, et carte de l'onglet Exposition de chaque service.
 *
 * Rattachement aux services à l'affichage (ServiceLinker), avec les expositions déjà relevées ; un
 * constat sans service reste affiché à part. L'absence de constat n'est jamais présentée comme une
 * preuve de bonne santé.
 *
 * GRC Manager : sur clic, un constat ouvert est ajouté à ses constats de tests de sécurité par sa
 * méthode de saisie manuelle (PentestFindings::addManual()), avec les droits de GRC.
 *
 * @phpstan-import-type Endpoint from ServiceLinker
 */
class NucleiFinding extends NucleiFindingBase
{
    /** Droit des analyses importées. */
    public const RIGHTNAME = ImageScan::RIGHTNAME;

    /** Filtres de l'écran ; sans filtre : tous les constats ouverts. */
    public const FILTER_SERIOUS = 'serious';
    public const FILTER_UNLINKED = 'unlinked';
    public const FILTER_UNVERIFIED = 'unverified';
    public const FILTER_RESOLVED = 'resolved';
    public const FILTERS = [
        self::FILTER_SERIOUS, self::FILTER_UNLINKED, self::FILTER_UNVERIFIED, self::FILTER_RESOLVED,
    ];

    /** Constats affichés au plus ; le nombre de ceux qui ne le sont pas est écrit. */
    public const MAX_SHOWN = 500;

    /** Classes de GRC Manager (2.109.0 et suivantes) : constats de tests de sécurité. */
    public const GRC_FINDINGS_CLASS = 'GlpiPlugin\\Grcmanager\\PentestFindings';
    public const GRC_PAGE_CLASS = 'GlpiPlugin\\Grcmanager\\ScannerImport';

    /** Gravités que GRC Manager accepte (« info » et « unknown » n'y sont pas des constats). */
    public const GRC_SEVERITIES = [
        NucleiParser::CRITICAL, NucleiParser::HIGH, NucleiParser::MEDIUM, NucleiParser::LOW,
    ];

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Constats Nuclei', 'dockerinventory')
            : __('Constat Nuclei', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-radar-2';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canUpdate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return ImageScan::canPurge();
    }

    public static function getPageURL(bool $full = true): string
    {
        return ImageVersion::getOverviewURL($full) . '?view=' . Menu::TAB_NUCLEI;
    }

    /**
     * @return array<string, array{label: string, color: string, icon: string, help: string}>
     */
    public static function severityInfos(): array
    {
        $help = __('Gravité donnée par le modèle Nuclei.', 'dockerinventory');
        $infos = [];
        foreach (self::GRC_SEVERITIES as $severity) {
            $infos[$severity] = ['help' => $help] + HarborArtifact::severityInfo($severity);
        }

        return $infos + [
            NucleiParser::INFO    => [
                'label' => __('Information', 'dockerinventory'),
                'color' => 'secondary',
                'icon'  => 'ti ti-info-circle',
                'help'  => __(
                    'Simple information selon le modèle ; un panneau d’administration visible en fait souvent partie.',
                    'dockerinventory'
                ),
            ],
            NucleiParser::UNKNOWN => ['help' => $help] + ImageScan::severityInfo(''),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function methodLabels(): array
    {
        return [
            ServiceLinker::METHOD_ROUTE => __('Rattaché par la route d’entrée (hôte et chemin)', 'dockerinventory'),
            ServiceLinker::METHOD_PORT  => __('Rattaché par le port publié sur ce nœud', 'dockerinventory'),
            ServiceLinker::METHOD_HOST  => __(
                'Rattaché par le nom d’hôte seulement, sur un autre port : à vérifier',
                'dockerinventory'
            ),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function proofLabels(): array
    {
        return [
            NucleiScan::PROOF_TESTED   => __(
                'Le même modèle a été relancé sur la même cible sans rien trouver.',
                'dockerinventory'
            ),
            NucleiScan::PROOF_DECLARED => __(
                'Absent d’un scan dont les cibles et les modèles ont été déclarés identiques.',
                'dockerinventory'
            ),
        ];
    }

    /**
     * Écran « Constats Nuclei » : constats visibles regroupés par service, non rattachés à part.
     *
     * @return array{groups: list<array{service: ?array<string, mixed>, findings: list<array<string, mixed>>}>,
     *     counts: array<string, int>, severities: array<string, int>, hidden: int}
     */
    public static function overview(string $filter = ''): array
    {
        $services = self::services();
        $counts = ['open' => 0, 'resolved' => 0] + array_fill_keys(self::FILTERS, 0);
        $severities = array_fill_keys(NucleiParser::SEVERITIES, 0);
        $groups = [];
        $shown = 0;
        $hidden = 0;
        foreach (self::findings($services) as $finding) {
            $counts['open'] += $finding['resolved'] ? 0 : 1;
            $in = [
                self::FILTER_SERIOUS    => !$finding['resolved']
                    && in_array($finding['severity_code'], [NucleiParser::CRITICAL, NucleiParser::HIGH], true),
                self::FILTER_UNLINKED   => !$finding['resolved'] && $finding['services'] === [],
                self::FILTER_UNVERIFIED => $finding['unverified'],
                self::FILTER_RESOLVED   => $finding['resolved'],
            ];
            foreach ($in as $name => $yes) {
                $counts[$name] += $yes ? 1 : 0;
            }
            if (!$finding['resolved']) {
                $severities[$finding['severity_code']]++;
            }
            if (!($in[$filter] ?? !$finding['resolved'])) {
                continue;
            }
            if (++$shown > self::MAX_SHOWN) {
                $hidden++;
                continue;
            }
            foreach ($finding['services'] === [] ? [0 => ''] : $finding['services'] as $serviceId => $method) {
                $groups[$serviceId]['findings'][] = ['method' => $method] + $finding;
            }
        }
        $list = [];
        foreach ($groups as $serviceId => $group) {
            $list[] = [
                'service'  => $serviceId > 0 ? [
                    'name'  => (string) $services[$serviceId]['name'],
                    'stack' => (string) $services[$serviceId]['stack_name'],
                    'url'   => Service::getFormURLWithID($serviceId),
                ] : null,
                'findings' => $group['findings'],
            ];
        }

        return ['groups' => $list, 'counts' => $counts, 'severities' => $severities, 'hidden' => $hidden];
    }

    /**
     * Constats rattachés à un service (onglet Exposition) : ouverts d'abord, puis ceux qui ne sont
     * plus constatés.
     *
     * @return array{findings: list<array<string, mixed>>, scans: int, page_url: string}
     */
    public static function forService(Service $service): array
    {
        $id = (int) $service->getID();
        $open = [];
        $resolved = [];
        // Tous les services : un constat va à la route la plus précise, pas à toutes celles de l'hôte.
        foreach (self::findings([$id => $service->fields] + self::services()) as $finding) {
            if (!isset($finding['services'][$id])) {
                continue;
            }
            $finding['method'] = $finding['services'][$id];
            if ($finding['resolved']) {
                $resolved[] = $finding;
            } else {
                $open[] = $finding;
            }
        }

        return [
            'findings' => array_merge($open, $resolved),
            'scans'    => count(NucleiScan::visible()),
            'page_url' => self::getPageURL(),
        ];
    }

    /**
     * Constats ouverts par service, pour le tableau des expositions : nombre et gravité la plus haute.
     *
     * @return array<int, array{count: int, severity: array{label: string, color: string, icon: string, help: string}}>
     */
    public static function openByService(): array
    {
        $result = [];
        foreach (self::findings(self::services()) as $finding) {
            if ($finding['resolved']) {
                continue;
            }
            foreach (array_keys($finding['services']) as $id) {
                // Constats triés par gravité : la première est la plus haute.
                $result[$id] ??= ['count' => 0, 'severity' => $finding['severity']];
                $result[$id]['count']++;
            }
        }

        return $result;
    }

    /**
     * Constats des entités actives, du plus grave au moins grave, avec leurs services.
     *
     * @param array<int, array<string, mixed>> $services Lignes de la table des services, par identifiant.
     * @return list<array<string, mixed>>
     */
    public static function findings(array $services): array
    {
        global $DB;

        $table = self::getTable();
        $rows = [];
        foreach (
            $DB->request([
                'FROM'  => $table,
                'WHERE' => (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true),
            ]) as $row
        ) {
            $rows[] = $row;
        }
        if ($rows === []) {
            return [];
        }
        // Dernier scan de chaque entité : un constat qu'il ne montre pas n'a pas été revu.
        $latest = [];
        foreach (NucleiScan::visible() as $scan) {
            $latest[(int) $scan['entities_id']] ??= (int) $scan['id'];
        }
        $endpoints = self::endpoints($services);
        $infos = self::severityInfos();
        $proofs = self::proofLabels();
        $grc = self::grcState();
        $findings = [];
        foreach ($rows as $row) {
            $resolved = $row['date_resolved'] !== null;
            $severity = isset($infos[(string) $row['severity']]) ? (string) $row['severity'] : NucleiParser::UNKNOWN;
            $place = [
                'scheme' => (string) $row['scheme'],
                'host'   => (string) $row['host'],
                'port'   => (int) $row['port'],
                'path'   => (string) $row['path'],
            ];
            $entityId = (int) $row['entities_id'];
            $findings[] = [
                'id'            => (int) $row['id'],
                'entities_id'   => $entityId,
                'name'          => (string) $row['name'],
                'template_id'   => (string) $row['template_id'],
                // Lien relu avant affichage : http ou https seulement.
                'template_url'  => preg_match('#^https?://#i', (string) $row['template_url']) === 1
                    ? (string) $row['template_url'] : '',
                'type'          => (string) $row['template_type'],
                'matcher'       => (string) $row['matcher'],
                'severity_code' => $severity,
                'severity'      => $infos[$severity],
                'cves'          => array_values(array_filter(explode(', ', (string) $row['cves']))),
                'location'      => NucleiParser::target($place),
                'target'        => (string) $row['target'],
                'description'   => (string) $row['description'],
                'remediation'   => (string) $row['remediation'],
                'date_first'    => (string) $row['date_first'],
                'date_last'     => (string) $row['date_last'],
                'date_resolved' => (string) $row['date_resolved'],
                'resolved'      => $resolved,
                'proof'         => $proofs[(string) $row['proof']] ?? '',
                'unverified'    => !$resolved
                    && (int) $row['plugin_dockerinventory_nucleiscans_id'] !== ($latest[$entityId] ?? 0),
                'services'      => ServiceLinker::link(
                    ['ip' => (string) $row['ip'], 'type' => (string) $row['template_type']] + $place,
                    $endpoints
                ),
                'in_grc'        => (int) $row['grc_finding'] > 0,
                'can_send'      => $grc['can_add'] && !$resolved && (int) $row['grc_finding'] === 0
                    && $entityId === (int) Session::getActiveEntity()
                    && in_array($severity, self::GRC_SEVERITIES, true),
            ];
        }
        $rank = array_flip(NucleiParser::SEVERITIES);
        usort($findings, static fn (array $a, array $b): int
            => [$rank[$a['severity_code']], $a['location'], $a['name'], $a['id']]
            <=> [$rank[$b['severity_code']], $b['location'], $b['name'], $b['id']]);

        return $findings;
    }

    /**
     * Services actifs des entités actives, par identifiant.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function services(): array
    {
        global $DB;

        $table = Service::getTable();
        $services = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'name', 'stack_name', 'kind', 'ports', 'routes', 'endpoint_uid',
                    'plugin_dockerinventory_connections_id',
                ],
                'FROM'   => $table,
                'WHERE'  => ['is_retired' => 0] + (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true),
                'ORDER'  => ['stack_name', 'name'],
            ]) as $row
        ) {
            $services[(int) $row['id']] = $row;
        }

        return $services;
    }

    /**
     * Points d'entrée des services : routes (hôte et chemin) et ports publiés, avec les noms et
     * adresses des nœuds qui les publient. Un port publié en mode « ingress » de Swarm ou un NodePort
     * répond sur tous les nœuds ; un port en mode « host », seulement là où le service tourne.
     *
     * @param array<int, array<string, mixed>> $services
     * @return list<Endpoint>
     */
    private static function endpoints(array $services): array
    {
        $nodes = self::nodes();
        $running = self::placements();
        $endpoints = [];
        foreach ($services as $id => $service) {
            $kind = (string) $service['kind'];
            $isKubernetes = in_array($kind, KubernetesMapper::workloadKinds(), true);
            $all = [];
            $own = [];
            $key = $service['plugin_dockerinventory_connections_id'] . '/' . $service['endpoint_uid'];
            foreach ($nodes[$key] ?? [] as $nodeId => $node) {
                $all = array_merge($all, $node['names']);
                if ($node['standalone'] || isset($running[$id][$nodeId])) {
                    $own = array_merge($own, $node['names']);
                }
            }
            foreach ($isKubernetes ? [] : explode(', ', (string) $service['ports']) as $entry) {
                $port = ExposureMapper::parsePort($entry);
                if ($port === null || $port['scope'] === ExposureMapper::SCOPE_LOCAL || $port['protocol'] !== 'tcp') {
                    continue;
                }
                $everywhere = $kind === PortainerMapper::KIND_SWARM && !str_ends_with(trim($entry), '(host)');
                $endpoints[] = [
                    'service' => $id,
                    'kind'    => ServiceLinker::KIND_PORT,
                    'hosts'   => $port['host'] !== '' ? [$port['host']] : ($everywhere ? $all : $own),
                    'port'    => $port['port'],
                    'path'    => '',
                ];
            }
            foreach (ExposureMapper::decode((string) $service['routes']) as $route) {
                $isPort = $route['source'] === ExposureMapper::SOURCE_K8S_SERVICE;
                $endpoints[] = [
                    'service' => $id,
                    'kind'    => $isPort ? ServiceLinker::KIND_PORT : ServiceLinker::KIND_ROUTE,
                    'hosts'   => $route['host'] !== '' ? [$route['host']] : ($isPort ? $all : []),
                    'port'    => $route['port'],
                    'path'    => $route['path'],
                ];
            }
        }

        return $endpoints;
    }

    /**
     * Nœuds actifs par connexion et environnement : nom d'hôte, adresse relevée et adresses IP de
     * l'ordinateur rattaché.
     *
     * @return array<string, array<int, array{names: list<string>, standalone: bool}>>
     */
    private static function nodes(): array
    {
        global $DB;

        $nodes = [];
        $computers = [];
        foreach ($DB->request(['FROM' => Node::getTable(), 'WHERE' => ['is_retired' => 0]]) as $row) {
            $key = $row['plugin_dockerinventory_connections_id'] . '/' . $row['endpoint_uid'];
            $nodes[$key][(int) $row['id']] = [
                'names'      => array_values(array_filter([
                    strtolower((string) $row['hostname']), strtolower((string) $row['address']),
                ])),
                'standalone' => $row['role'] === PortainerMapper::ROLE_STANDALONE,
            ];
            if ((int) $row['computers_id'] > 0) {
                $computers[(int) $row['computers_id']][] = [$key, (int) $row['id']];
            }
        }
        if ($computers !== []) {
            foreach (
                $DB->request([
                    'SELECT' => ['name', 'mainitems_id'],
                    'FROM'   => 'glpi_ipaddresses',
                    'WHERE'  => [
                        'mainitemtype' => 'Computer',
                        'mainitems_id' => array_keys($computers),
                        'is_deleted'   => 0,
                    ],
                ]) as $row
            ) {
                $address = strtolower((string) $row['name']);
                if ($address === '' || $address === '::1' || str_starts_with($address, '127.')) {
                    continue;
                }
                foreach ($computers[(int) $row['mainitems_id']] as [$key, $nodeId]) {
                    $nodes[$key][$nodeId]['names'][] = $address;
                }
            }
        }

        return $nodes;
    }

    /**
     * @return array<int, array<int, true>> Service => nœuds où il tourne.
     */
    private static function placements(): array
    {
        global $DB;

        $running = [];
        foreach ($DB->request(['FROM' => 'glpi_plugin_dockerinventory_services_nodes']) as $row) {
            $running[(int) $row['plugin_dockerinventory_services_id']]
                [(int) $row['plugin_dockerinventory_nodes_id']] = true;
        }

        return $running;
    }

    /**
     * GRC Manager actif, avec ses constats de tests de sécurité.
     *
     * @return array{available: bool, can_add: bool, page_url: string}
     */
    public static function grcState(): array
    {
        $findings = self::GRC_FINDINGS_CLASS;
        $page = self::GRC_PAGE_CLASS;
        if (
            !Plugin::isPluginActive(Exposure::GRC_PLUGIN)
            || !class_exists($findings) || !method_exists($findings, 'addManual')
            || !class_exists($page) || !method_exists($page, 'canManage') || !method_exists($page, 'canView')
            || !method_exists($page, 'getSearchURL')
        ) {
            return ['available' => false, 'can_add' => false, 'page_url' => ''];
        }
        $available = (bool) $page::canView();

        return [
            'available' => $available,
            'can_add'   => $available && self::canCreate() && (bool) $page::canManage(),
            'page_url'  => $available ? $page::getSearchURL() . '?source=pentest' : '',
        ];
    }

    /**
     * @return \Closure(array<string, string>): int|null
     */
    private static function grcAdder(): ?\Closure
    {
        $class = self::GRC_FINDINGS_CLASS;
        if (!self::grcState()['can_add'] || !method_exists($class, 'addManual')) {
            return null;
        }

        return static fn (array $input): int => (int) $class::addManual($input);
    }

    /**
     * Ajoute un constat ouvert à GRC Manager, sur clic, une seule fois.
     *
     * @param \Closure(array<string, string>): int|null $add Enregistre le constat et renvoie son
     *     identifiant (0 : refusé) ; par défaut, GRC Manager s'il est actif et si le profil le permet.
     * @return array{ok: bool, message: string}
     */
    public static function sendToGrc(int $id, ?\Closure $add = null): array
    {
        $add ??= self::grcAdder();
        $finding = new self();
        if ($id <= 0 || $add === null || !self::canCreate() || !$finding->can($id, UPDATE)) {
            return [
                'ok'      => false,
                'message' => __('Vous n’avez pas le droit d’ajouter ce constat.', 'dockerinventory'),
            ];
        }
        $row = $finding->fields;
        if ((int) $row['entities_id'] !== (int) Session::getActiveEntity()) {
            // GRC enregistre dans l'entité active.
            return ['ok' => false, 'message' => __(
                'Placez-vous dans l’entité du constat avant de l’ajouter à GRC Manager.',
                'dockerinventory'
            )];
        }
        if (
            $row['date_resolved'] !== null || (int) $row['grc_finding'] > 0
            || !in_array((string) $row['severity'], self::GRC_SEVERITIES, true)
        ) {
            return ['ok' => false, 'message' => __(
                'Ce constat est déjà dans GRC Manager, n’est plus constaté ou n’a pas de gravité.',
                'dockerinventory'
            )];
        }
        $location = NucleiParser::target([
            'scheme' => (string) $row['scheme'],
            'host'   => (string) $row['host'],
            'port'   => (int) $row['port'],
            'path'   => (string) $row['path'],
        ]);
        $grcId = $add([
            'host'     => (string) $row['host'],
            'port'     => (int) $row['port'] > 0 ? (string) $row['port'] : '',
            'name'     => (string) $row['name'],
            'level'    => (string) $row['severity'],
            'date'     => substr((string) $row['date_last'], 0, 10),
            'location' => $location,
            'family'   => mb_substr('Nuclei ' . $row['template_id'], 0, 128),
            'cves'     => (string) $row['cves'],
            'solution' => (string) $row['remediation'],
        ]);
        if ($grcId <= 0) {
            return ['ok' => false, 'message' => __('GRC Manager a refusé ce constat.', 'dockerinventory')];
        }
        $finding->update(['id' => $id, 'grc_finding' => $grcId], false);

        return ['ok' => true, 'message' => __('Constat ajouté à GRC Manager.', 'dockerinventory')];
    }
}

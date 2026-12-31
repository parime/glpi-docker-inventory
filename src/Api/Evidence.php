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

namespace GlpiPlugin\Dockerinventory\Api;

use DbUtils;
use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\Benchmark;
use GlpiPlugin\Dockerinventory\Certificate;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\ImageProvenance;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespaceInventory;
use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\NucleiFinding;
use GlpiPlugin\Dockerinventory\NucleiScan;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessMapper;
use GlpiPlugin\Dockerinventory\PortainerAccess;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Version\VersionChange;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;
use GlpiPlugin\Dockerinventory\Version\VersionLinker;
use GlpiPlugin\Dockerinventory\VolumeBackup;

/**
 * API de lecture publique et stable (#10), pour les autres plugins (preuves de GRC Manager :
 * A.5.9, A.8.8, A.8.9, A.8.13, A.8.24, A.8.32 ; revue des accès aux plateformes, A.5.18 et A.8.2 ;
 * combinaisons à risque, #85 ; provenance et signature des images, A.5.21 et A.8.30, #76 ;
 * réseaux et cloisonnement Kubernetes, A.8.20 et A.8.22, #199 ; licences des composants des images,
 * A.5.32, #77 ; alertes d'exécution de Falco, A.8.16, #202).
 * Lecture seule : aucune méthode n'écrit.
 *
 * Contrat :
 * - chaque méthode renvoie null si l'utilisateur n'a pas le droit de lecture des services du
 *   plugin ; sinon, seulement ce qu'il voit dans le plugin (entités actives, droits) ;
 * - chaque ligne porte son `entities_id`, pour que l'appelant puisse revérifier ;
 * - les libellés, couleurs et icônes Tabler viennent du plugin (dans la langue de la session) ;
 * - VERSION augmente quand une clé disparaît ou change de sens ; une clé ajoutée ne la change pas.
 */
final class Evidence
{
    public const VERSION = 1;

    /** Plateformes de la revue des accès (accessReview()). */
    public const PLATFORM_PORTAINER = 'portainer';
    public const PLATFORM_KUBERNETES = 'kubernetes';

    /** Écarts de version qui demandent une mise à jour (correctif, mineure, majeure). */
    public const OUTDATED_GAPS = [
        VersionComparator::GAP_MAJOR,
        VersionComparator::GAP_MINOR,
        VersionComparator::GAP_PATCH,
    ];

    public static function canRead(): bool
    {
        return Service::canView();
    }

    /**
     * Inventaire (A.5.9) : services, stacks et nœuds actifs ou retirés, et, pour qui peut voir les
     * connexions, la date du dernier import réussi de chacune.
     *
     * @return array{services: int, retired_services: int, stacks: int, nodes: int,
     *     services_url: string, can_view_connections: bool,
     *     connections: list<array{id: int, name: string, type: string, type_label: string,
     *     entities_id: int, last_success_date: string, last_status: int, last_status_label: string,
     *     url: string}>}|null
     */
    public static function inventory(): ?array
    {
        global $DB;

        if (!self::canRead()) {
            return null;
        }
        $services = 0;
        $retired = 0;
        $stacks = [];
        foreach (
            $DB->request([
                'SELECT' => ['is_retired', 'plugin_dockerinventory_stacks_id'],
                'FROM'   => Service::getTable(),
                'WHERE'  => self::entityCriteria(Service::getTable()),
            ]) as $row
        ) {
            if ((int) $row['is_retired'] === 1) {
                $retired++;
                continue;
            }
            $services++;
            if ((int) $row['plugin_dockerinventory_stacks_id'] > 0) {
                $stacks[(int) $row['plugin_dockerinventory_stacks_id']] = true;
            }
        }

        // Les nœuds n'ont pas d'entité : celle de leur connexion.
        $nodes = 0;
        foreach (
            $DB->request([
                'SELECT'     => ['n.id'],
                'FROM'       => Node::getTable() . ' AS n',
                'INNER JOIN' => [
                    Connection::getTable() . ' AS c' => [
                        'ON' => ['n' => 'plugin_dockerinventory_connections_id', 'c' => 'id'],
                    ],
                ],
                'WHERE'      => ['n.is_retired' => 0] + self::entityCriteria('c'),
            ]) as $row
        ) {
            $nodes++;
        }

        $connections = [];
        $canViewConnections = Connection::canView();
        if ($canViewConnections) {
            $types = Connection::typeLabels();
            $columns = ['id', 'name', 'type', 'entities_id', 'last_import_status'];
            if (Connection::hasSuccessDate()) {
                $columns[] = 'last_success_date';
            }
            foreach (
                $DB->request([
                    'SELECT' => $columns,
                    'FROM'   => Connection::getTable(),
                    'WHERE'  => ['is_active' => 1] + self::entityCriteria(Connection::getTable()),
                    'ORDER'  => ['type', 'name'],
                ]) as $row
            ) {
                $type = (string) $row['type'];
                $connections[] = [
                    'id'                => (int) $row['id'],
                    'name'              => (string) $row['name'],
                    'type'              => $type,
                    'type_label'        => $types[$type] ?? $type,
                    'entities_id'       => (int) $row['entities_id'],
                    'last_success_date' => (string) ($row['last_success_date'] ?? ''),
                    'last_status'       => (int) $row['last_import_status'],
                    'last_status_label' => Connection::statusLabel((int) $row['last_import_status']),
                    'url'               => Connection::getFormURLWithID((int) $row['id']),
                ];
            }
        }

        return [
            'services'             => $services,
            'retired_services'     => $retired,
            'stacks'               => count($stacks),
            'nodes'                => $nodes,
            'services_url'         => Service::getSearchURL(),
            'can_view_connections' => $canViewConnections,
            'connections'          => $connections,
        ];
    }

    /**
     * Écarts de version des services actifs (A.8.8) : nombre par écart, et les services en retard
     * d'un correctif, d'une version mineure ou majeure (les plus graves d'abord).
     *
     * @return array{counts: array<string, int>, gaps: array<string, array{label: string, color: string,
     *     icon: string, help: string}>, outdated: list<array{service: string, url: string, stack: string,
     *     image: string, deployed_tag: string, latest_tag: string, gap: string, entities_id: int}>,
     *     outdated_total: int, page_url: string}|null
     */
    public static function versionGaps(int $limit = 20): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $counts = array_fill_keys(VersionComparator::GAPS, 0);
        $outdated = [];
        foreach (ImageVersion::fetch(['v.plugin_dockerinventory_services_id' => ['>', 0]]) as $row) {
            if ((int) ($row['service_retired'] ?? 0) === 1 || ($row['service_name'] ?? null) === null) {
                continue;
            }
            $gap = (string) $row['gap'];
            $counts[$gap] = ($counts[$gap] ?? 0) + 1;
            if (in_array($gap, self::OUTDATED_GAPS, true)) {
                $outdated[] = [
                    'service'      => (string) $row['service_name'],
                    'url'          => Service::getFormURLWithID((int) $row['plugin_dockerinventory_services_id']),
                    'stack'        => (string) ($row['stack_name'] ?? ''),
                    'image'        => (string) $row['image'],
                    'deployed_tag' => (string) $row['deployed_tag'],
                    'latest_tag'   => (string) $row['latest_tag'],
                    'gap'          => $gap,
                    'entities_id'  => (int) $row['entities_id'],
                ];
            }
        }

        return [
            'counts'         => $counts,
            'gaps'           => ImageVersion::gapInfos(),
            'outdated'       => array_slice($outdated, 0, max(0, $limit)),
            'outdated_total' => count($outdated),
            'page_url'       => ImageVersion::getOverviewURL(),
        ];
    }

    /**
     * Vulnérabilités des images déployées, d'après les analyses de Harbor (A.8.8) : nombre de
     * services par gravité, et les services dont l'image a des vulnérabilités critiques ou hautes.
     *
     * @return array{has_harbor: bool, counts: array<string, int>, severities: array<string,
     *     array{label: string, color: string, icon: string, help: string}>,
     *     services: list<array{service: string, url: string, stack: string, image: string, tag: string,
     *     severity: string, critical: int, high: int, fixable: int, entities_id: int}>,
     *     services_total: int, page_url: string}|null
     */
    public static function vulnerabilities(int $limit = 20): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $overview = HarborArtifact::overview('', '', '', false);
        $entities = self::serviceEntities();
        $rows = [];
        foreach ($overview['deployed'] as $service) {
            $code = (string) $service['severity_code'];
            $artifact = $service['artifact'];
            if (
                !is_array($artifact)
                || !in_array($code, [HarborMapper::SEVERITY_CRITICAL, HarborMapper::SEVERITY_HIGH], true)
                || !isset($entities[(int) $service['id']])
            ) {
                continue;
            }
            $rows[] = [
                'service'     => (string) $service['name'],
                'url'         => (string) $service['url'],
                'stack'       => (string) $service['stack_name'],
                'image'       => (string) $service['image'],
                'tag'         => (string) $service['tag'],
                'severity'    => $code,
                'critical'    => (int) $artifact['counts'][HarborMapper::SEVERITY_CRITICAL],
                'high'        => (int) $artifact['counts'][HarborMapper::SEVERITY_HIGH],
                'fixable'     => (int) $artifact['fixable'],
                'entities_id' => $entities[(int) $service['id']],
            ];
        }

        return [
            'has_harbor'     => HarborArtifact::visibleHarborHosts() !== [],
            'counts'         => $overview['deployed_counts'],
            'severities'     => HarborArtifact::severityInfos(),
            'services'       => array_slice($rows, 0, max(0, $limit)),
            'services_total' => count($rows),
            'page_url'       => HarborArtifact::getPageURL(),
        ];
    }

    /**
     * Configuration des services actifs (A.8.9) : image, tag, empreinte, réplicas et ports, et la
     * provenance de chaque image (registre maîtrisé ou non). La liste des registres maîtrisés n'est
     * pas renvoyée : elle comprend les hôtes des connexions Harbor de toutes les entités.
     *
     * @return array{services: list<array{service: string, url: string, stack: string, image: string,
     *     tag: string, digest: string, replicas: string, replicas_ok: bool, ports: list<string>,
     *     provenance: string, entities_id: int}>, services_total: int, provenance_counts: array<string, int>,
     *     provenances: array<string, array{label: string, color: string, icon: string, help: string}>,
     *     services_url: string}|null
     */
    public static function configuration(int $limit = 50): ?array
    {
        global $DB;

        if (!self::canRead()) {
            return null;
        }
        $managed = HarborArtifact::managedHosts();
        $counts = [
            HarborLinker::PROVENANCE_MANAGED   => 0,
            HarborLinker::PROVENANCE_UNMANAGED => 0,
            HarborLinker::PROVENANCE_UNKNOWN   => 0,
        ];
        $rows = [];
        foreach (
            $DB->request([
                'FROM'  => Service::getTable(),
                'WHERE' => ['is_retired' => 0] + self::entityCriteria(Service::getTable()),
                'ORDER' => ['stack_name', 'name'],
            ]) as $row
        ) {
            $present = Service::present($row);
            $provenance = HarborLinker::provenance($present['image'], $managed);
            $counts[$provenance]++;
            $rows[] = [
                'service'     => $present['name'],
                'url'         => $present['url'],
                'stack'       => $present['stack_name'],
                'image'       => $present['image'],
                'tag'         => $present['tag'],
                'digest'      => VersionLinker::shortDigest($present['digest']),
                'replicas'    => $present['replicas'],
                'replicas_ok' => $present['replicas_ok'],
                'ports'       => $present['ports'],
                'provenance'  => $provenance,
                'entities_id' => (int) $row['entities_id'],
            ];
        }

        return [
            'services'          => array_slice($rows, 0, max(0, $limit)),
            'services_total'    => count($rows),
            'provenance_counts' => $counts,
            'provenances'       => HarborArtifact::provenanceInfos(),
            'services_url'      => Service::getSearchURL(),
        ];
    }

    /**
     * Provenance des images des services actifs (#76, A.5.21 et A.8.30) : registre maîtrisé ou non, tag
     * mobile, signature lue dans Harbor. `signature_counts` sépare les images signées, sans signature et
     * non vérifiées ('') : une signature non lue n'est jamais comptée comme absente. `services` : ceux
     * qui ont au moins un constat (`findings` : unmanaged, moving_tag, unsigned).
     *
     * @return array{images: int, provenance_counts: array<string, int>, moving_tags: int,
     *     signature_counts: array{signed: int, unsigned: int, unverified: int},
     *     findings: array<string, array{label: string, color: string, icon: string, help: string}>,
     *     services: list<array{service: string, url: string, stack: string, image: string, tag: string,
     *     digest: string, provenance: string, signature: string, signature_label: string,
     *     findings: list<string>, entities_id: int}>, services_total: int, page_url: string}|null
     */
    public static function imageProvenance(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $overview = HarborArtifact::overview('', '', '', false);
        $found = $overview['findings'];
        $images = count($overview['deployed']);
        $provenances = array_fill_keys(array_keys(HarborArtifact::provenanceInfos()), 0);
        $infos = ImageProvenance::findingInfos();
        unset($infos[ImageProvenance::SIGNATURE_UNVERIFIED]);
        $rows = [];
        foreach ($overview['deployed'] as $service) {
            $provenances[$service['provenance_code']]++;
            $findings = array_values(array_intersect($service['findings'], array_keys($infos)));
            if ($findings === []) {
                continue;
            }
            $rows[] = [
                'service'         => (string) $service['name'],
                'url'             => (string) $service['url'],
                'stack'           => (string) $service['stack_name'],
                'image'           => (string) $service['image'],
                'tag'             => (string) $service['tag'],
                'digest'          => (string) $service['digest'],
                'provenance'      => (string) $service['provenance_code'],
                'signature'       => (string) $service['signature_code'],
                'signature_label' => (string) $service['signature']['label'],
                'findings'        => $findings,
                'entities_id'     => (int) $service['entities_id'],
            ];
        }
        $unsigned = $found[ImageProvenance::UNSIGNED];
        $unverified = $found[ImageProvenance::SIGNATURE_UNVERIFIED];

        return [
            'images'            => $images,
            'provenance_counts' => $provenances,
            'moving_tags'       => $found[ImageProvenance::MOVING_TAG],
            'signature_counts'  => [
                'signed'     => $images - $unsigned - $unverified,
                'unsigned'   => $unsigned,
                'unverified' => $unverified,
            ],
            'findings'          => $infos,
            'services'          => array_slice($rows, 0, max(0, $limit)),
            'services_total'    => count($rows),
            'page_url'          => HarborArtifact::getPageURL(),
        ];
    }

    /**
     * Licences des composants des images déployées (#77, A.5.32), d'après leur SBOM : des faits, aucun avis
     * juridique. `services` : ceux dont l'image a un composant de la liste à surveiller, avec le nombre de
     * composants par niveau (applies : la licence s'applique ; unclear : à vérifier ; choice : au choix).
     * Un service sans SBOM n'est pas compté comme conforme : voir `without_sbom`.
     *
     * @return array{watched: list<string>, active_services: int, without_sbom: int, with_unknown: int,
     *     levels: array<string, array{label: string, color: string, icon: string, help: string}>,
     *     services: list<array{service: string, url: string, stack: string, image: string, tag: string,
     *     sbom_url: string, components: int, unknown: int, levels: array<string, int>, licenses: list<string>,
     *     entities_id: int}>, services_total: int, page_url: string}|null
     */
    public static function imageLicenses(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $all = ImageSbom::byService();
        $rows = [];
        $without = 0;
        $unknown = 0;
        foreach ($all as ['service' => $service, 'sbom' => $sbom]) {
            if ($sbom === null) {
                $without++;
                continue;
            }
            $unknown += $sbom['unknown'] > 0 ? 1 : 0;
            if ($sbom['watched'] === 0) {
                continue;
            }
            $flagged = array_filter($sbom['licenses'], static fn (array $license): bool => $license['level'] !== '');
            $rows[] = [
                'service'     => (string) $service['name'],
                'url'         => Service::getFormURLWithID((int) $service['id']),
                'stack'       => (string) $service['stack_name'],
                'image'       => (string) $service['image'],
                'tag'         => (string) $service['tag'],
                'sbom_url'    => $sbom['url'],
                'components'  => $sbom['total'],
                'unknown'     => $sbom['unknown'],
                'levels'      => $sbom['levels'],
                'licenses'    => array_column($flagged, 'text'),
                'entities_id' => (int) $service['entities_id'],
            ];
        }

        return [
            'watched'         => LicenseSettings::get(),
            'active_services' => count($all),
            'without_sbom'    => $without,
            'with_unknown'    => $unknown,
            'levels'          => ImageSbom::levelInfos(),
            'services'        => array_slice($rows, 0, max(0, $limit)),
            'services_total'  => count($rows),
            'page_url'        => ImageSbom::getPageURL(),
        ];
    }

    /**
     * Exposition des services actifs (#72, matrice des flux de GRC Manager) : ports publiés, routes
     * Traefik, ingress et services Kubernetes exposés, avec leur portée (internet, host, internal,
     * local). Seuls les services qui ont au moins une exposition sont renvoyés.
     *
     * @return array{services: list<array{service: string, url: string, stack: string, appliances_id: int,
     *     exposures: list<array{source: string, host: string, path: string, tls: bool, port: int,
     *     protocol: string, scope: string}>, internet: bool, entities_id: int}>, services_total: int,
     *     internet_total: int, page_url: string}|null
     */
    public static function exposure(int $limit = 50): ?array
    {
        global $DB;

        if (!self::canRead()) {
            return null;
        }
        $rows = [];
        $internet = 0;
        foreach (
            $DB->request([
                'FROM'  => Service::getTable(),
                'WHERE' => ['is_retired' => 0] + self::entityCriteria(Service::getTable()),
                'ORDER' => ['stack_name', 'name'],
            ]) as $row
        ) {
            $exposures = [];
            $public = false;
            foreach (Exposure::exposuresOf($row) as $exposure) {
                $public = $public || $exposure['scope'] === ExposureMapper::SCOPE_INTERNET;
                $exposures[] = [
                    'source'   => $exposure['source'],
                    'host'     => $exposure['host'],
                    'path'     => $exposure['path'],
                    'tls'      => $exposure['tls'],
                    'port'     => $exposure['port'],
                    'protocol' => $exposure['protocol'],
                    'scope'    => $exposure['scope'],
                ];
            }
            if ($exposures === []) {
                continue;
            }
            $internet += $public ? 1 : 0;
            $rows[] = [
                'service'       => (string) $row['name'],
                'url'           => Service::getFormURLWithID((int) $row['id']),
                'stack'         => (string) $row['stack_name'],
                'appliances_id' => (int) $row['appliances_id'],
                'exposures'     => $exposures,
                'internet'      => $public,
                'entities_id'   => (int) $row['entities_id'],
            ];
        }

        return [
            'services'       => array_slice($rows, 0, max(0, $limit)),
            'services_total' => count($rows),
            'internet_total' => $internet,
            'page_url'       => Exposure::getPageURL(),
        ];
    }

    /**
     * Configuration à risque des services actifs (#71, A.8.9) : taux de services analysés sans
     * écart ouvert (les écarts couverts par une exception en cours ne comptent pas), répartition
     * par gravité la plus haute et services qui ont au moins un écart, avec leurs exceptions.
     *
     * @return array{analysed: int, compliant: int, not_analysed: int, with_exception: int,
     *     expiring: int, rate: int|null, rate_serious: int|null, by_severity: array<string, int>,
     *     services: list<array{service: string, url: string, stack: string, worst: string, open: int,
     *     findings: list<array{code: string, label: string, severity: string, detail: string,
     *     exception: string, exception_end: string, expiring: bool}>, entities_id: int}>, services_total: int,
     *     page_url: string}|null
     */
    public static function hardening(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $data = Hardening::overview();
        $labels = Hardening::infos();
        $rows = [];
        foreach ($data['services'] as $service) {
            $findings = [];
            foreach ($service['findings'] as $finding) {
                $findings[] = [
                    'code'          => (string) $finding['code'],
                    'label'         => $labels[$finding['code']]['label'] ?? (string) $finding['code'],
                    'severity'      => (string) $finding['severity'],
                    'detail'        => (string) $finding['detail'],
                    'exception'     => (string) $finding['exception'],
                    'exception_end' => is_array($finding['exception_row'])
                        ? (string) $finding['exception_row']['date_end']
                        : '',
                    // #99 : exception en cours qui finit dans HardeningException::REMIND_DAYS jours au plus.
                    'expiring'      => (bool) $finding['expiring'],
                ];
            }
            $rows[] = [
                'service'     => (string) $service['name'],
                'url'         => (string) $service['url'],
                'stack'       => (string) $service['stack_name'],
                'worst'       => (string) $service['worst'],
                'open'        => (int) $service['open'],
                'findings'    => $findings,
                'entities_id' => (int) $service['entities_id'],
            ];
        }
        $counts = $data['counts'];
        $bySeverity = [];
        foreach (HardeningMapper::SEVERITIES as $severity) {
            $bySeverity[$severity] = (int) $counts[$severity];
        }

        return [
            'analysed'       => $counts['analysed'],
            'compliant'      => $counts['compliant'],
            'not_analysed'   => $counts['not_analysed'],
            'with_exception' => $counts['with_exception'],
            'expiring'       => $counts['expiring'],
            'rate'           => $data['rate'],
            'rate_serious'   => $data['rate_serious'],
            'by_severity'    => $bySeverity,
            'services'       => array_slice($rows, 0, max(0, $limit)),
            'services_total' => count($rows),
            'page_url'       => Hardening::getPageURL(),
        ];
    }

    /**
     * Rapports de conformité importés (#75, A.8.9) : dernier rapport de chaque outil, hôte, nœud ou
     * cluster, avec son taux et le nombre de contrôles conformes, en échec et non évalués. Les plus
     * en échec d'abord.
     *
     * @return array{reports: list<array{tool: string, target: string, benchmark: string,
     *     rate: int|null, passed: int, failed: int, unchecked: int, date: string, scan_date: string,
     *     entities_id: int}>, reports_total: int, failed_total: int, page_url: string}|null
     */
    public static function benchmarks(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $rows = [];
        foreach (Benchmark::series() as $report) {
            $rows[] = [
                'tool'        => (string) $report['tool_label'],
                'target'      => (string) $report['target'],
                'benchmark'   => (string) $report['benchmark'],
                'rate'        => $report['rate'],
                'passed'      => (int) $report['passed'],
                'failed'      => (int) $report['failed'],
                'unchecked'   => (int) $report['unchecked'],
                'date'        => (string) $report['date'],
                'scan_date'   => (string) $report['scan_date'],
                'entities_id' => (int) $report['entities_id'],
            ];
        }

        return [
            'reports'       => array_slice($rows, 0, max(0, $limit)),
            'reports_total' => count($rows),
            'failed_total'  => (int) array_sum(array_column($rows, 'failed')),
            'page_url'      => Benchmark::getPageURL(),
        ];
    }

    /**
     * Constats des scans Nuclei importés (#74, A.8.8) : constats ouverts par gravité, constats sans
     * service, constats que le dernier import ne permet pas de vérifier, et date du dernier scan. Un
     * compte à zéro ne prouve pas que les services sont sains : `last_scan` vide veut dire qu'aucun
     * fichier n'a été importé.
     *
     * @return array{last_scan: string, scans: int, by_severity: array<string, int>, open_total: int,
     *     unlinked_total: int, unverified_total: int, resolved_total: int,
     *     findings: list<array{name: string, template: string, severity: string, cves: list<string>,
     *     location: string, services: list<int>, date_first: string, date_last: string,
     *     unverified: bool, entities_id: int}>, page_url: string}|null
     */
    public static function nucleiFindings(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $scans = NucleiScan::visible();
        $overview = NucleiFinding::overview();
        $rows = [];
        foreach ($overview['groups'] as $group) {
            foreach ($group['findings'] as $finding) {
                $rows[$finding['id']] = [
                    'name'        => $finding['name'],
                    'template'    => $finding['template_id'],
                    'severity'    => $finding['severity_code'],
                    'cves'        => $finding['cves'],
                    'location'    => $finding['location'],
                    'services'    => array_keys($finding['services']),
                    'date_first'  => $finding['date_first'],
                    'date_last'   => $finding['date_last'],
                    'unverified'  => $finding['unverified'],
                    'entities_id' => $finding['entities_id'],
                ];
            }
        }
        $rank = array_flip(array_keys($overview['severities']));
        usort($rows, static fn (array $a, array $b): int => $rank[$a['severity']] <=> $rank[$b['severity']]);

        return [
            'last_scan'        => (string) ($scans[0]['date_end'] ?? ''),
            'scans'            => count($scans),
            'by_severity'      => $overview['severities'],
            'open_total'       => $overview['counts']['open'],
            'unlinked_total'   => $overview['counts'][NucleiFinding::FILTER_UNLINKED],
            'unverified_total' => $overview['counts'][NucleiFinding::FILTER_UNVERIFIED],
            'resolved_total'   => $overview['counts'][NucleiFinding::FILTER_RESOLVED],
            'findings'         => array_slice($rows, 0, max(0, $limit)),
            'page_url'         => NucleiFinding::getPageURL(),
        ];
    }

    /**
     * Alertes d'exécution de Falco (#202, A.8.16) des RuntimeAlert::RECENT_DAYS derniers jours : occurrences
     * regroupées par règle et par origine. `sources` : connexions Falco lues, avec leur dernière lecture ; vide,
     * un compte à zéro ne prouve rien. `priority` et `by_priority` : rang de Falco, 0 pour la plus grave.
     *
     * @return array{sources: list<array{name: string, last_read: string, status: string}>, recent_days: int,
     *     priorities: array<int, array{label: string, color: string, icon: string}>,
     *     by_priority: array<int, int>, alerts_total: int, unlinked_total: int,
     *     alerts: list<array{rule: string, priority: int, services_id: int, occurrences: int,
     *     first_date: string, last_date: string, tickets_id: int, entities_id: int}>, page_url: string}|null
     */
    public static function runtimeAlerts(int $limit = 50): ?array
    {
        global $DB;

        if (!self::canRead()) {
            return null;
        }
        $counts = array_fill_keys(array_keys(RuntimeAlert::priorityInfos()), 0);
        $unlinked = 0;
        $alerts = [];
        foreach (
            $DB->request([
                'FROM'  => RuntimeAlert::getTable(),
                'WHERE' => ['last_date' => ['>=', RuntimeAlert::recentDate()]]
                    + self::entityCriteria(RuntimeAlert::getTable()),
                'ORDER' => ['priority ASC', 'last_date DESC', 'id DESC'],
            ]) as $row
        ) {
            $counts[(int) $row['priority']] = ($counts[(int) $row['priority']] ?? 0) + 1;
            $unlinked += (int) $row['plugin_dockerinventory_services_id'] === 0 ? 1 : 0;
            if (count($alerts) < $limit) {
                $alerts[] = [
                    'rule'        => (string) $row['rule'],
                    'priority'    => (int) $row['priority'],
                    'services_id' => (int) $row['plugin_dockerinventory_services_id'],
                    'occurrences' => (int) $row['occurrences'],
                    'first_date'  => (string) $row['first_date'],
                    'last_date'   => (string) $row['last_date'],
                    'tickets_id'  => (int) $row['tickets_id'],
                    'entities_id' => (int) $row['entities_id'],
                ];
            }
        }

        return [
            'sources'        => array_map(static fn (array $source): array => [
                'name'      => (string) $source['name'],
                'last_read' => (string) $source['date'],
                'status'    => (string) $source['status_label'],
            ], Connection::sourceRows([Connection::TYPE_FALCO])),
            'recent_days'    => RuntimeAlert::RECENT_DAYS,
            'priorities'     => RuntimeAlert::priorityInfos(),
            'by_priority'    => $counts,
            'alerts_total'   => array_sum($counts),
            'unlinked_total' => $unlinked,
            'alerts'         => $alerts,
            'page_url'       => RuntimeAlert::getPageURL(),
        ];
    }

    /**
     * Combinaisons à risque des services actifs (#85, A.8.8 et A.8.9) : services exposés qui
     * cumulent une vulnérabilité critique ou exploitée activement (CISA KEV) de leur image et/ou un
     * écart de configuration dangereux. Calcul local, comme la sous-page « Exposition ». Les plus
     * graves d'abord.
     *
     * @return array{scope_setting: string, by_severity: array<string, int>,
     *     services: list<array{service: string, url: string, stack: string, worst: string,
     *     combinations: list<array{code: string, label: string, severity: string, scope: string,
     *     help: string, fix: string, reasons: list<array{code: string, label: string}>}>,
     *     entities_id: int}>, services_total: int, page_url: string}|null
     */
    public static function riskCombinations(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $bySeverity = array_fill_keys(HardeningMapper::SEVERITIES, 0);
        $rows = [];
        foreach (Exposure::overview()['combinations'] as $service) {
            $combinations = [];
            foreach ($service['combinations'] as $combination) {
                $reasons = [];
                foreach ($combination['reasons'] as $i => $code) {
                    $reasons[] = ['code' => (string) $code, 'label' => (string) $combination['reason_labels'][$i]];
                }
                $combinations[] = [
                    'code'     => (string) $combination['code'],
                    'label'    => (string) $combination['label'],
                    'severity' => (string) $combination['severity'],
                    'scope'    => (string) $combination['scope'],
                    'help'     => (string) $combination['help'],
                    'fix'      => (string) $combination['fix'],
                    'reasons'  => $reasons,
                ];
            }
            $worst = (string) $service['combination_worst'];
            $bySeverity[$worst]++;
            $rows[] = [
                'service'      => (string) $service['name'],
                'url'          => (string) $service['url'],
                'stack'        => (string) $service['stack_name'],
                'worst'        => $worst,
                'combinations' => $combinations,
                'entities_id'  => (int) $service['entities_id'],
            ];
        }

        return [
            'scope_setting'  => RiskCombination::scopeSetting(),
            'by_severity'    => $bySeverity,
            'services'       => array_slice($rows, 0, max(0, $limit)),
            'services_total' => count($rows),
            'page_url'       => Exposure::getPageURL() . '&filter=' . Exposure::FILTER_COMBINATION,
        ];
    }

    /**
     * Sauvegarde des volumes des services actifs (#78, A.8.13) : volumes nommés ou persistants,
     * ceux qui ont une sauvegarde déclarée (« sauvegardé par… », date de dernière vérification) et
     * les services qui ont au moins un volume sans déclaration. Déclarations faites dans le plugin :
     * il ne lance ni ne contrôle aucune sauvegarde.
     *
     * @return array{volumes: int, backed_up: int, rate: int|null, services_with_volumes: int,
     *     services_unbacked: int, services: list<array{service: string, url: string, stack: string,
     *     volumes: list<array{name: string, label: string, backed_up_by: string, date_verified: string}>,
     *     unbacked: int, entities_id: int}>, services_total: int, unbacked_url: string}|null
     */
    public static function backups(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $data = VolumeBackup::overview();
        // Services avec un volume sans déclaration d'abord.
        $services = $data['services'];
        usort($services, static fn (array $a, array $b): int => $b['unbacked'] <=> $a['unbacked']);

        return [
            'volumes'               => $data['volumes'],
            'backed_up'             => $data['backed_up'],
            'rate'                  => $data['volumes'] > 0
                ? (int) round(100 * $data['backed_up'] / $data['volumes'])
                : null,
            'services_with_volumes' => $data['services_with_volumes'],
            'services_unbacked'     => $data['services_unbacked'],
            'services'              => array_slice($services, 0, max(0, $limit)),
            'services_total'        => count($services),
            'unbacked_url'          => VolumeBackup::unbackedSearchURL(),
        ];
    }

    /**
     * Certificats TLS des routes HTTPS des services actifs (#78, A.8.24) : émetteur, date
     * d'expiration et état (valid, expiring, expired, error, unchecked) d'après la dernière lecture,
     * délai d'alerte réglé, et services qui présentent chaque certificat.
     *
     * @return array{certificates: list<array{host: string, port: int, status: string, days: int|null,
     *     subject: string, issuer: string, not_after: string, self_signed: bool, error: string,
     *     date_check: string, services: list<string>}>, counts: array{total: int, expiring: int,
     *     expired: int, errors: int, unchecked: int}, warning_days: int, statuses: array<string,
     *     array{label: string, color: string, icon: string}>, page_url: string}|null
     */
    public static function certificates(int $limit = 50): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $data = Certificate::overview();
        $rows = [];
        foreach (array_slice($data['certificates'], 0, max(0, $limit)) as $certificate) {
            $rows[] = [
                'host'        => (string) $certificate['host'],
                'port'        => (int) $certificate['port'],
                'status'      => (string) $certificate['status'],
                'days'        => $certificate['days'],
                'subject'     => (string) $certificate['subject'],
                'issuer'      => (string) $certificate['issuer'],
                'not_after'   => (string) $certificate['not_after'],
                'self_signed' => (bool) $certificate['self_signed'],
                'error'       => (string) $certificate['error'],
                'date_check'  => (string) $certificate['date_check'],
                'services'    => array_column($certificate['services'], 'name'),
            ];
        }

        return [
            'certificates' => $rows,
            'counts'       => $data['counts'],
            'warning_days' => $data['warning_days'],
            'statuses'     => Certificate::statusInfos(),
            'page_url'     => Exposure::getPageURL(),
        ];
    }

    /**
     * Changements de version observés depuis une date (A.8.32), les plus récents d'abord.
     *
     * @param string $since Date et heure (« AAAA-MM-JJ HH:MM:SS »).
     * @return array{changes: list<array{date: string, service: string, url: string, stack: string,
     *     kind: string, kind_label: string, old_image: string, new_image: string, old_tag: string,
     *     new_tag: string, old_digest: string, new_digest: string, entities_id: int}>, total: int}|null
     */
    public static function versionChanges(string $since, int $limit = 50): ?array
    {
        global $DB;

        if (!self::canRead() || !$DB->tableExists(VersionChange::TABLE)) {
            return null;
        }
        $where = ['date_change' => ['>=', $since]] + self::entityCriteria(VersionChange::TABLE);
        $labels = self::changeLabels();
        $changes = [];
        $total = 0;
        foreach (
            $DB->request([
                'FROM'  => VersionChange::TABLE,
                'WHERE' => $where,
                'ORDER' => ['date_change DESC', 'id DESC'],
            ]) as $row
        ) {
            $total++;
            if (count($changes) >= max(0, $limit)) {
                continue;
            }
            $serviceId = (int) $row['plugin_dockerinventory_services_id'];
            $kind = (string) $row['kind'];
            $changes[] = [
                'date'        => (string) $row['date_change'],
                'service'     => (string) $row['service_name'],
                'url'         => $serviceId > 0 ? Service::getFormURLWithID($serviceId) : '',
                'stack'       => (string) $row['stack_name'],
                'kind'        => $kind,
                'kind_label'  => $labels[$kind] ?? $kind,
                'old_image'   => (string) $row['old_image'],
                'new_image'   => (string) $row['new_image'],
                'old_tag'     => (string) $row['old_tag'],
                'new_tag'     => (string) $row['new_tag'],
                'old_digest'  => VersionLinker::shortDigest((string) $row['old_digest']),
                'new_digest'  => VersionLinker::shortDigest((string) $row['new_digest']),
                'entities_id' => (int) $row['entities_id'],
            ];
        }

        return ['changes' => $changes, 'total' => $total];
    }

    /**
     * @return array<string, string>
     */
    public static function changeLabels(): array
    {
        return [
            VersionChange::KIND_IMAGE  => __('Autre image', 'dockerinventory'),
            VersionChange::KIND_TAG    => __('Nouveau tag', 'dockerinventory'),
            VersionChange::KIND_DIGEST => __('Image reconstruite (même tag)', 'dockerinventory'),
        ];
    }

    /**
     * Entité des services actifs visibles, par identifiant.
     *
     * @return array<int, int>
     */
    private static function serviceEntities(): array
    {
        global $DB;

        $entities = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'entities_id'],
                'FROM'   => Service::getTable(),
                'WHERE'  => ['is_retired' => 0] + self::entityCriteria(Service::getTable()),
            ]) as $row
        ) {
            $entities[(int) $row['id']] = (int) $row['entities_id'];
        }

        return $entities;
    }

    /**
     * @return array<int|string, mixed>
     */
    private static function entityCriteria(string $table): array
    {
        return (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true);
    }

    /**
     * Plateforme (#201, A.8.8) : versions du serveur Kubernetes, des kubelets, des runtimes et de
     * Docker Engine avec leur fin de support et le décalage de version, et objets qui utilisent une
     * API retirée de Kubernetes. Les dates ne sont connues que si la source des cycles de vie est
     * activée (eol_enabled).
     *
     * @return array{eol_enabled: bool, components: list<array{connection: string, connections_id: int,
     *     component: string, runtime: string, version: string, product: string, cycle: string,
     *     status: string, eol: string, skew: string|null, nodes: int}>, counts: array<string, int>,
     *     skewed: int, deprecated_apis: int, statuses: array<string, array{label: string, color: string,
     *     icon: string, help: string}>, page_url: string}|null
     */
    public static function platform(): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $counts = array_fill_keys(CycleMatcher::STATUSES, 0);
        $skewed = 0;
        $components = [];
        foreach (PlatformInventory::components(LifecycleChecker::current()) as $component) {
            $status = (string) $component['eol']['status_code'];
            $counts[$status] = ($counts[$status] ?? 0) + 1;
            $skewed += $component['skew'] === null ? 0 : 1;
            $components[] = [
                'connection'     => $component['connection'],
                'connections_id' => $component['connections_id'],
                'component'      => $component['component'],
                'runtime'        => $component['runtime'],
                'version'        => $component['version'],
                'product'        => $component['product'],
                'cycle'          => (string) $component['eol']['cycle'],
                'status'         => $status,
                'eol'            => (string) $component['eol']['eol'],
                'skew'           => $component['skew'],
                'nodes'          => count($component['nodes']),
            ];
        }

        return [
            'eol_enabled'     => Settings::enabled(),
            'components'      => $components,
            'counts'          => $counts,
            'skewed'          => $skewed,
            'deprecated_apis' => count(PlatformInventory::migrations()),
            'statuses'        => LifecycleProduct::statusInfos(),
            'page_url'        => ImageVersion::getEolURL(),
        ];
    }

    /**
     * Réseaux et cloisonnement (#199, A.8.20 et A.8.22) : par namespace Kubernetes, politiques
     * réseau, refus par défaut, charges non couvertes et niveaux Pod Security. `netpol_read` faux :
     * politiques non lues, à ne pas compter comme absentes. `cni_verified` est toujours faux :
     * l'effet des politiques dépend du plugin réseau du cluster, que le plugin ne vérifie pas.
     *
     * @return array{cni_verified: bool, counts: array{namespaces: int, netpol_unread: int,
     *     without_policy: int, deny_ingress: int, deny_egress: int, uncovered_ingress: int,
     *     uncovered_egress: int, pss_enforced: int}, namespaces: list<array<string, mixed>>,
     *     namespaces_total: int, page_url: string}|null
     */
    public static function network(int $limit = 200): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $rows = NamespaceInventory::visible();
        $counts = [
            'namespaces' => count($rows), 'netpol_unread' => 0, 'without_policy' => 0, 'deny_ingress' => 0,
            'deny_egress' => 0, 'uncovered_ingress' => 0, 'uncovered_egress' => 0, 'pss_enforced' => 0,
        ];
        foreach ($rows as $row) {
            $counts['pss_enforced'] += (int) $row['enforced'];
            if (!$row['netpol_read']) {
                $counts['netpol_unread']++;
                continue;
            }
            $counts['without_policy'] += (int) ($row['netpol_count'] === 0);
            $counts['deny_ingress'] += (int) $row['deny_ingress'];
            $counts['deny_egress'] += (int) $row['deny_egress'];
            $counts['uncovered_ingress'] += count($row['uncovered_ingress']);
            $counts['uncovered_egress'] += count($row['uncovered_egress']);
        }

        return [
            'cni_verified'     => false,
            'counts'           => $counts,
            'namespaces'       => array_slice($rows, 0, max(0, $limit)),
            'namespaces_total' => count($rows),
            'page_url'         => Hardening::getPageURL(),
        ];
    }

    /**
     * Revue des accès aux plateformes (#81, #90 ; A.5.18, A.8.2), pour une campagne de revue des
     * accès (GRC Manager, Personnes et accès > Revues des accès) : utilisateurs Portainer et
     * sujets Kubernetes à revoir (liaisons à privilèges ou avec écart, hors objets par défaut de
     * Kubernetes), chacun avec sa plateforme, sa source, ses écarts, sa gravité et, quand il est
     * rapproché, l'utilisateur GLPI (identifiant, actif ou non). Rien n'est décidé ici : l'appelant
     * fige la liste et le relecteur garde ou retire chaque accès sur la plateforme.
     *
     * @return array{accounts: list<array{platform: string, source: string, connections_id: int,
     *     account: string, kind: string, privileged: bool, role: string, scope: string,
     *     findings: list<array{code: string, label: string, severity: string}>, severity: string,
     *     glpi_users_id: int, glpi_user_active: bool|null, entities_id: int, url: string}>,
     *     accounts_total: int, counts: array{portainer: int, kubernetes: int, privileged: int,
     *     unmatched: int, disabled: int}, sources: list<array{platform: string, connections_id: int,
     *     name: string, date: string, status: int, status_label: string}>,
     *     severities: array<string, array{label: string, color: string, icon: string}>,
     *     page_urls: array{kubernetes: string, portainer: string}}|null
     */
    public static function accessReview(int $limit = 500): ?array
    {
        if (!self::canRead()) {
            return null;
        }
        $accounts = [];
        $counts = ['portainer' => 0, 'kubernetes' => 0, 'privileged' => 0, 'unmatched' => 0, 'disabled' => 0];
        $sources = [];

        $portainer = PortainerAccess::overview(AccessReview::FILTER_ALL);
        $portainerInfos = PortainerAccess::infos();
        $portainerUrl = PortainerAccess::getPageURL();
        foreach ($portainer['connections'] as $connection) {
            $sources[] = self::source(self::PLATFORM_PORTAINER, $connection);
        }
        foreach ($portainer['users'] as $user) {
            $findings = [];
            foreach ($user['findings'] as $code) {
                $findings[] = [
                    'code'     => $code,
                    'label'    => $portainerInfos[$code]['label'] ?? $code,
                    'severity' => PortainerAccessMapper::severityOf($code),
                ];
            }
            $glpi = $user['glpi_user'];
            $privileged = $user['role'] === PortainerAccessMapper::ROLE_ADMIN;
            $accounts[] = [
                'platform'         => self::PLATFORM_PORTAINER,
                'source'           => (string) $user['server'],
                'connections_id'   => (int) $user['connections_id'],
                'account'          => (string) $user['username'],
                'kind'             => 'user',
                'privileged'       => $privileged,
                'role'             => $privileged
                    ? __('Administrateur', 'dockerinventory')
                    : __('Utilisateur standard', 'dockerinventory'),
                'scope'            => implode(', ', array_column($user['environments'], 'name')),
                'findings'         => $findings,
                'severity'         => (string) $user['severity'],
                'glpi_users_id'    => is_array($glpi) ? (int) $glpi['id'] : 0,
                'glpi_user_active' => is_array($glpi) ? (bool) $glpi['active'] : null,
                'entities_id'      => (int) $user['entities_id'],
                'url'              => $portainerUrl,
            ];
            $counts['portainer']++;
        }

        $kubernetes = AccessReview::overview();
        $kubernetesInfos = AccessReview::infos();
        $levels = AccessReview::levelInfos();
        $kubernetesUrl = AccessReview::getPageURL();
        foreach ($kubernetes['clusters'] as $cluster) {
            $sources[] = self::source(self::PLATFORM_KUBERNETES, $cluster);
        }
        $kinds = [
            RbacMapper::SUBJECT_USER            => 'user',
            RbacMapper::SUBJECT_GROUP           => 'group',
            RbacMapper::SUBJECT_SERVICE_ACCOUNT => 'service_account',
        ];
        foreach ($kubernetes['bindings'] as $binding) {
            $findings = [];
            foreach ($binding['findings'] as $code) {
                $findings[] = [
                    'code'     => $code,
                    'label'    => $kubernetesInfos[$code]['label'] ?? $code,
                    'severity' => RbacMapper::severityOf($code),
                ];
            }
            $glpi = $binding['glpi_user'];
            $subject = (string) $binding['subject_name'];
            if ((string) $binding['subject_namespace'] !== '') {
                $subject = $binding['subject_namespace'] . '/' . $subject;
            }
            $accounts[] = [
                'platform'         => self::PLATFORM_KUBERNETES,
                'source'           => (string) $binding['cluster'],
                'connections_id'   => (int) $binding['connections_id'],
                'account'          => $subject,
                'kind'             => $kinds[$binding['subject_kind']] ?? 'user',
                'privileged'       => in_array(
                    $binding['role_level'],
                    [RbacMapper::LEVEL_CLUSTER_ADMIN, RbacMapper::LEVEL_PRIVILEGED],
                    true
                ),
                'role'             => ($levels[$binding['role_level']]['label'] ?? '') . ' ('
                    . $binding['role_kind'] . ' ' . $binding['role_name'] . ')',
                'scope'            => $binding['binding_namespace'] !== ''
                    ? (string) $binding['binding_namespace']
                    : __('Tout le cluster', 'dockerinventory'),
                'findings'         => $findings,
                'severity'         => (string) $binding['severity'],
                'glpi_users_id'    => is_array($glpi) ? (int) $glpi['id'] : 0,
                // Revue Kubernetes : seuls les utilisateurs GLPI non supprimés sont rapprochés.
                'glpi_user_active' => is_array($glpi) ? true : null,
                'entities_id'      => (int) $binding['entities_id'],
                'url'              => $kubernetesUrl,
            ];
            $counts['kubernetes']++;
        }

        foreach ($accounts as $account) {
            $counts['privileged'] += $account['privileged'] ? 1 : 0;
            $person = $account['kind'] === 'user';
            $counts['unmatched'] += $person && $account['glpi_users_id'] === 0 ? 1 : 0;
            $counts['disabled'] += $account['glpi_user_active'] === false ? 1 : 0;
        }
        usort(
            $accounts,
            static fn (array $a, array $b): int => [RbacMapper::rank($a['severity']), $a['platform'], $a['account']]
                <=> [RbacMapper::rank($b['severity']), $b['platform'], $b['account']]
        );
        $severities = [];
        foreach (AccessReview::severityInfos() as $code => $info) {
            $severities[$code] = ['label' => $info['label'], 'color' => $info['color'], 'icon' => $info['icon']];
        }

        return [
            'accounts'       => array_slice($accounts, 0, max(0, $limit)),
            'accounts_total' => count($accounts),
            'counts'         => $counts,
            'sources'        => $sources,
            'severities'     => $severities,
            'page_urls'      => ['kubernetes' => $kubernetesUrl, 'portainer' => $portainerUrl],
        ];
    }

    /**
     * @param array<string, mixed> $row Ligne de PortainerAccess::connectionRows() ou AccessReview::clusterRows().
     * @return array{platform: string, connections_id: int, name: string, date: string, status: int,
     *     status_label: string}
     */
    private static function source(string $platform, array $row): array
    {
        return [
            'platform'       => $platform,
            'connections_id' => (int) $row['id'],
            'name'           => (string) $row['name'],
            'date'           => (string) $row['date'],
            'status'         => (int) $row['status'],
            'status_label'   => (string) $row['status_label'],
        ];
    }
}

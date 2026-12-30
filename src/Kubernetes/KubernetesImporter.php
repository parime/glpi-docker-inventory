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

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\Helm\ChartRepository;
use GlpiPlugin\Dockerinventory\Helm\HelmInventory;
use GlpiPlugin\Dockerinventory\Helm\HelmMapper;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Platform\PlatformRules;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceSizing;
use GlpiPlugin\Dockerinventory\Sizing\UsageReader;
use GlpiPlugin\Dockerinventory\Ticket\EnvTickets;

/**
 * Import en lecture seule d'un cluster Kubernetes, dans les mêmes tables que Portainer :
 * - namespace qui a au moins une charge (hors namespaces ignorés) => application GLPI (Appliance),
 *   comme une stack : celle déjà liée, sinon une application du même nom dans l'entité de la
 *   connexion, sinon une nouvelle ; une application existante n'est jamais modifiée ;
 * - conteneur d'un Deployment, StatefulSet, DaemonSet ou CronJob => fiche de service ;
 * - nœud => rattaché à l'ordinateur du même nom (complet ou court), sinon de la même adresse IP,
 *   dans l'entité de la connexion et ses sous-entités, s'il est unique ;
 * - charge disparue d'une liste lue en entier => « retirée », jamais supprimée ;
 * - liste refusée (403), limitée (429) ou en erreur : rien n'en est retiré, import « partiel » ou
 *   « avertissement » ; après une limite (429), plus aucun appel jusqu'à l'import suivant ;
 * - aucune charge trouvée alors que des services étaient actifs : rien n'est retiré (une perte de
 *   droits ne vide jamais l'inventaire) ;
 * - releases Helm (#88) déduites des étiquettes des objets déjà lus (HelmMapper).
 *
 * @phpstan-import-type Workload from KubernetesMapper
 * @phpstan-import-type TicketReport from \GlpiPlugin\Dockerinventory\Ticket\UpdateTickets
 * @phpstan-type K8sReport array{status: int, version: string, namespaces: int, stacks: int, services: int,
 *     retired: int, nodes: int, linked_nodes: int, appliances_created: int, helm_releases: int, requests: int,
 *     errors: list<array{endpoint: string, code: string}>, warnings: list<array{endpoint: string, code: string}>,
 *     metrics: array{enabled: bool, measured: int, skipped: int, error: string}, tickets?: TicketReport}
 */
final class KubernetesImporter
{
    /** Le compte ne voit aucun namespace. */
    public const WARNING_NO_NAMESPACE = 'k8s_no_namespace';

    /** Le compte ne peut pas lister une ressource (403) : rien n'en est lu ni retiré. */
    public const WARNING_FORBIDDEN = 'k8s_forbidden_resource';

    /** Aucune charge trouvée alors que des services étaient actifs : rien n'est retiré. */
    public const WARNING_EMPTY_KEPT = 'k8s_empty_kept';

    /** Liste trop longue (plus de MAX_PAGES pages) : rien n'en est retiré. */
    public const WARNING_INCOMPLETE = 'k8s_incomplete';

    /** @var \Closure(Connection): KubernetesClient */
    private \Closure $clientFactory;

    private InventoryStore $store;

    private bool $rateLimited = false;

    /** @var array<string, true> Ressources lues en partie seulement. */
    private array $incomplete = [];

    /**
     * @param (\Closure(Connection): KubernetesClient)|null $clientFactory
     */
    public function __construct(
        ?\Closure $clientFactory = null,
        private readonly ?ChartRepository $chartRepository = null
    ) {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): KubernetesClient
            => $connection->getKubernetesClient();
    }

    /**
     * @return K8sReport
     */
    public function import(Connection $connection): array
    {
        global $DB;

        $this->store = new InventoryStore((string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')));
        $this->rateLimited = false;
        $this->incomplete = [];
        $report = [
            'status'             => Connection::STATUS_OK,
            'version'            => '',
            'namespaces'         => 0,
            'stacks'             => 0,
            'services'           => 0,
            'retired'            => 0,
            'nodes'              => 0,
            'linked_nodes'       => 0,
            'appliances_created' => 0,
            'helm_releases'      => 0,
            'requests'           => 0,
            'errors'             => [],
            'warnings'           => [],
            'metrics'            => UsageReader::DISABLED,
        ];
        $client = ($this->clientFactory)($connection);
        $connectionId = (int) $connection->getID();
        $clusterName = (string) ($connection->fields['name'] ?? '');
        $excluded = KubernetesMapper::excludedPatterns((string) ($connection->fields['k8s_excluded_namespaces'] ?? ''));

        try {
            $report['version'] = $client->version();
            $namespaces = $client->list('namespaces');
        } catch (KubernetesException $e) {
            if ($e->getMessage() === KubernetesException::FORBIDDEN) {
                $report['warnings'][] = ['endpoint' => 'namespaces', 'code' => self::WARNING_FORBIDDEN];
                $report['status'] = Connection::STATUS_WARNING;
            } else {
                $report['errors'][] = ['endpoint' => '', 'code' => $e->getMessage()];
                $report['status'] = Connection::STATUS_ERROR;
            }
            $report['requests'] = $client->requests();
            $this->store->saveReport($connection, $report, $report['status']);

            return $report;
        }
        if ($report['version'] !== '') {
            // Version du serveur (#201), gardée quand un import suivant échoue.
            $DB->update(Connection::getTable(), ['k8s_server_version' => $report['version']], ['id' => $connectionId]);
        }
        $names = KubernetesMapper::namespaceNames($namespaces['items']);
        $report['namespaces'] = count($names);
        if ($names === []) {
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_NO_NAMESPACE];
        }

        // Listes du cluster ; une liste illisible vaut null (rien n'en est déduit ni retiré).
        $lists = [];
        $resources = [
            'nodes', 'pods', 'replicasets', 'cronjobs', 'deployments', 'statefulsets', 'daemonsets', 'services',
            'ingresses', 'networkpolicies',
        ];
        foreach ($resources as $resource) {
            $lists[$resource] = $this->read($client, $resource, $report);
        }

        // Nœuds.
        $nodeRows = [];
        $seenNodes = [];
        foreach ($lists['nodes'] ?? [] as $item) {
            $node = KubernetesMapper::mapNode($item);
            if ($node === null) {
                continue;
            }
            $nodeRows[$node['hostname']] = $this->store->upsertNode($connection, 0, $node);
            $seenNodes[] = $nodeRows[$node['hostname']];
            $report['nodes']++;
        }

        // Charges, rattachées à leurs pods.
        $podIndex = KubernetesMapper::podIndex(
            $lists['pods'] ?? [],
            $lists['replicasets'] ?? [],
            KubernetesMapper::cronJobNames($lists['cronjobs'] ?? [])
        );
        $podsRead = $lists['pods'] !== null && !isset($this->incomplete['pods']);
        $readKinds = [];
        $workloads = [];
        foreach (KubernetesMapper::WORKLOAD_RESOURCES as $kind => $resource) {
            if ($lists[$resource] === null) {
                continue;
            }
            if (!isset($this->incomplete[$resource])) {
                $readKinds[] = $kind;
            }
            $workloads = array_merge($workloads, KubernetesMapper::mapWorkloads(
                $kind,
                $lists[$resource],
                $podIndex,
                $excluded,
                // Variables d'environnement seulement si la connexion le demande (#200).
                $connection->checksEnvironment()
            ));
        }

        // API retirées (#201) : lues dans les listes déjà chargées, aucune requête de plus.
        $migrations = [];
        $migrationKinds = [];
        $isExcluded = static fn (string $ns): bool => KubernetesMapper::isExcluded($ns, $excluded);
        $sources = KubernetesMapper::WORKLOAD_RESOURCES + ['replicaset' => 'replicasets', 'ingress' => 'ingresses'];
        foreach ($sources as $kind => $resource) {
            if ($lists[$resource] === null || isset($this->incomplete[$resource])) {
                continue;
            }
            $migrationKinds[] = $kind;
            $migrations = array_merge($migrations, PlatformRules::migrations($kind, $lists[$resource], $isExcluded));
        }
        PlatformInventory::replaceMigrations($connectionId, $migrationKinds, $migrations, $this->store->now());

        // Exposition (#72) : routes recalculées seulement si services et ingress sont lus en entier ;
        // sinon les routes du dernier import sont gardées.
        $routesRead = $lists['services'] !== null && $lists['ingresses'] !== null
            && !isset($this->incomplete['services']) && !isset($this->incomplete['ingresses']);
        if ($routesRead) {
            $objects = [];
            foreach (KubernetesMapper::WORKLOAD_RESOURCES as $kind => $resource) {
                $objects[$kind] = $lists[$resource] ?? [];
            }
            $routes = ExposureMapper::kubernetesRoutes($lists['services'], $lists['ingresses'], $objects);
            foreach ($workloads as $i => $workload) {
                $workloads[$i]['routes'] = ExposureMapper::encode(
                    $routes[ExposureMapper::workloadKey($workload['service_uid'])] ?? []
                );
            }
        }

        // Protections des namespaces (#199). Politiques non lues (droit absent, erreur, liste
        // coupée) : « non lu », jamais « aucune politique ».
        $policies = $lists['networkpolicies'] !== null && !isset($this->incomplete['networkpolicies'])
            ? NamespacePosture::policies($lists['networkpolicies'])
            : null;
        $pods = [];
        foreach ($workloads as $workload) {
            $pods[$workload['stack_name']][$workload['workload']] = [
                'namespace' => $workload['stack_name'],
                'workload'  => $workload['workload'],
                'labels'    => $workload['pod_labels'],
            ];
        }
        $posture = [];
        foreach (NamespacePosture::levels($namespaces['items']) as $name => $levels) {
            if (KubernetesMapper::isExcluded((string) $name, $excluded)) {
                continue;
            }
            $members = array_values($pods[$name] ?? []);
            $posture[$name] = $levels + [
                'name'      => (string) $name,
                'workloads' => count($members),
                'network'   => $policies === null
                    ? null : NamespacePosture::network($policies[$name] ?? [], $members),
            ];
        }
        foreach ($workloads as $i => $workload) {
            $row = $posture[$workload['stack_name']] ?? null;
            if ($row === null) {
                continue;
            }
            $workloads[$i]['hardening'] = HardeningMapper::encode(HardeningMapper::withNamespace(
                HardeningMapper::decode($workload['hardening']) ?? [],
                NamespacePosture::findings($row, $row['network'], $row['name'], $workload['workload'])
            ));
        }
        if ($posture !== []) {
            NamespaceInventory::replace($connectionId, array_values($posture), $this->store->now());
        }

        $stackRows = [];
        $seenStacks = [];
        $seenServices = [];
        $measured = [];
        foreach ($workloads as $workload) {
            $namespace = $workload['stack_name'];
            if (!isset($stackRows[$namespace])) {
                $stackRows[$namespace] = $this->store->upsertStack(
                    $connection,
                    0,
                    0,
                    $namespace,
                    KubernetesMapper::STACK_KIND,
                    sprintf(
                        __(
                            'Créée par le plugin Inventaire Docker pour le namespace Kubernetes « %1$s » (%2$s).',
                            'dockerinventory'
                        ),
                        $namespace,
                        $clusterName
                    )
                );
                $seenStacks[] = $stackRows[$namespace]['id'];
                $report['stacks']++;
            }
            $serviceId = $this->store->upsertService(
                $connection,
                0,
                $clusterName,
                $workload,
                $stackRows[$namespace],
                !$podsRead
            );
            if ($podsRead) {
                $this->store->replacePlacement($serviceId, $workload['placement'], $nodeRows);
            }
            $seenServices[] = $serviceId;
            $kind = explode('/', $workload['workload'], 2);
            $measured[$serviceId] = [
                'key'       => $kind[0] . '/' . $namespace . '/' . ($kind[1] ?? ''),
                'container' => $workload['container_names'],
            ];
            $report['services']++;
        }

        $allKinds = count($readKinds) === count(KubernetesMapper::WORKLOAD_RESOURCES);
        $nodesRead = $lists['nodes'] !== null && !isset($this->incomplete['nodes']);
        if ($seenServices === [] && $this->store->activeServices($connectionId) > 0) {
            // Perte de droits plutôt que tout supprimé dans le cluster : l'inventaire est gardé.
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_EMPTY_KEPT];
        } else {
            if ($readKinds !== []) {
                $report['retired'] = $this->store->retire(
                    Service::getTable(),
                    $connectionId,
                    ['kind' => $readKinds],
                    $seenServices
                );
            }
            if ($allKinds) {
                $this->store->retire(
                    InventoryStore::STACKS_TABLE,
                    $connectionId,
                    ['kind' => KubernetesMapper::STACK_KIND],
                    $seenStacks
                );
            }
            if ($nodesRead) {
                $this->store->retire(Node::getTable(), $connectionId, [], $seenNodes);
            }
        }

        // Releases Helm (#88) : étiquettes des listes déjà lues, jamais les Secrets de Helm.
        $labelled = [];
        $helmRead = $seenServices !== [];
        foreach (HelmMapper::RESOURCES as $resource) {
            $labelled = array_merge($labelled, $lists[$resource] ?? []);
            $helmRead = $helmRead && $lists[$resource] !== null && !isset($this->incomplete[$resource]);
        }
        $releases = HelmMapper::releases($labelled, $isExcluded);
        $report['helm_releases'] = count($releases);
        array_push($report['warnings'], ...HelmInventory::refresh(
            $connection,
            $releases,
            $helmRead,
            $this->store->now(),
            $this->chartRepository
        ));

        // Consommation (#93) : une seule liste, si la connexion la demande ; sans effet sur l'état de l'import.
        if ($connection->measuresUsage() && !$this->rateLimited) {
            $report['metrics'] = UsageReader::kubernetes(
                $client,
                $connectionId,
                $measured,
                $podIndex,
                $this->store->now()
            );
        }
        ServiceSizing::refresh($connectionId);

        $report['requests'] = $client->requests();
        $report['appliances_created'] = $this->store->appliancesCreated;
        $report['linked_nodes'] = $this->store->linkedNodes;
        if ($report['errors'] !== []) {
            $report['status'] = Connection::STATUS_PARTIAL;
        } elseif ($report['warnings'] !== []) {
            $report['status'] = Connection::STATUS_WARNING;
        }
        if ($connection->checksEnvironment()) {
            $report['tickets'] = (new EnvTickets())->process($connectionId);
        }
        $this->store->saveReport($connection, $report, $report['status']);

        return $report;
    }

    /**
     * Liste complète d'une ressource, ou null si elle n'a pas pu être lue en entier.
     *
     * @param key-of<KubernetesClient::RESOURCES> $resource
     * @param K8sReport $report
     * @return list<array<string, mixed>>|null
     */
    private function read(KubernetesClient $client, string $resource, array &$report): ?array
    {
        if ($this->rateLimited) {
            // Limite atteinte : plus d'appel jusqu'à l'import suivant (rien n'est attendu ici).
            return null;
        }
        try {
            $page = $client->list($resource);
        } catch (KubernetesException $e) {
            if ($e->getMessage() === KubernetesException::FORBIDDEN) {
                $report['warnings'][] = ['endpoint' => $resource, 'code' => self::WARNING_FORBIDDEN];
            } else {
                $report['errors'][] = ['endpoint' => $resource, 'code' => $e->getMessage()];
                $this->rateLimited = $e->getMessage() === KubernetesException::RATE_LIMITED;
            }

            return null;
        }
        if (!$page['complete']) {
            // Lue en partie : ce qui est lu est enregistré, rien n'en est retiré.
            $report['warnings'][] = ['endpoint' => $resource, 'code' => self::WARNING_INCOMPLETE];
            $this->incomplete[$resource] = true;
        }

        return $page['items'];
    }
}

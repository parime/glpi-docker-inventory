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

use GlpiPlugin\Dockerinventory\Compat\Http;

/**
 * Lecture seule de l'API d'un cluster Kubernetes, uniquement par des requêtes GET, avec le jeton
 * d'un compte de service (en-tête « Authorization: Bearer ») :
 * - GET /version : version du cluster ;
 * - GET /api/v1/{namespaces,nodes,pods} ;
 * - GET /apis/apps/v1/{deployments,statefulsets,daemonsets,replicasets} ;
 * - GET /apis/batch/v1/cronjobs ;
 * - GET /api/v1/services et /apis/networking.k8s.io/v1/ingresses (exposition, #72) ;
 * - GET /apis/networking.k8s.io/v1/networkpolicies (politiques réseau par namespace, #199) ;
 * - GET /apis/rbac.authorization.k8s.io/v1/{clusterroles,clusterrolebindings,roles,rolebindings} et
 *   GET /api/v1/serviceaccounts (revue des droits, #90). Jamais les secrets ;
 * - GET /apis/aquasecurity.github.io/v1alpha1/{vulnerabilityreports,configauditreports,
 *   exposedsecretreports,rbacassessmentreports} : rapports de Trivy Operator (#89), par pages plus
 *   petites (TRIVY_PAGE_SIZE) car chaque rapport peut peser jusqu'à 1,5 Mio ;
 * - GET /apis/metrics.k8s.io/{v1beta1,v1}/pods : consommation des pods (#93), si la connexion le demande.
 * Listes de tout le cluster (ClusterRole get/list/watch), paginées par l'API (limit, continue) : au
 * plus MAX_PAGES pages par liste, au-delà la liste est « incomplète » et rien n'en est retiré.
 *
 * Les erreurs sont des KubernetesException (codes stables, jamais le texte d'origine ni le jeton).
 * Transport injectable (tests sans réseau) ; par défaut le client HTTP de GLPI, sans redirection,
 * contexte Kubernetes (réseaux privés en GLPI 12), avec le certificat d'autorité de la connexion
 * s'il est renseigné. Aucun « watch » n'est ouvert : chaque lecture est une liste ponctuelle.
 *
 * @phpstan-type Page array{items: list<array<string, mixed>>, complete: bool}
 */
final class KubernetesClient
{
    public const PAGE_SIZE = 500;

    public const MAX_PAGES = 40;

    /** Listes lues par l'import, dans l'ordre : nom de la ressource => chemin de l'API. */
    public const RESOURCES = [
        'namespaces'   => '/api/v1/namespaces',
        'nodes'        => '/api/v1/nodes',
        'pods'         => '/api/v1/pods',
        'replicasets'  => '/apis/apps/v1/replicasets',
        'deployments'  => '/apis/apps/v1/deployments',
        'statefulsets' => '/apis/apps/v1/statefulsets',
        'daemonsets'   => '/apis/apps/v1/daemonsets',
        'cronjobs'     => '/apis/batch/v1/cronjobs',
        // Exposition (#72) : services (NodePort, LoadBalancer, sélecteurs) et ingress.
        'services'     => '/api/v1/services',
        'ingresses'    => '/apis/networking.k8s.io/v1/ingresses',
        // Politiques réseau (#199),
        // https://kubernetes.io/docs/reference/kubernetes-api/policy-resources/network-policy-v1/
        'networkpolicies' => '/apis/networking.k8s.io/v1/networkpolicies',
    ];

    /**
     * Listes de la revue des droits (#90), hors import : nom de la ressource => chemin de l'API
     * (https://kubernetes.io/docs/reference/kubernetes-api/authorization-resources/ et
     * https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/service-account-v1/).
     */
    public const RBAC_RESOURCES = [
        'clusterroles'        => '/apis/rbac.authorization.k8s.io/v1/clusterroles',
        'clusterrolebindings' => '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings',
        'roles'               => '/apis/rbac.authorization.k8s.io/v1/roles',
        'rolebindings'        => '/apis/rbac.authorization.k8s.io/v1/rolebindings',
        'serviceaccounts'     => '/api/v1/serviceaccounts',
    ];

    /**
     * Rapports de Trivy Operator (#89), hors import : nom de la ressource => chemin de l'API
     * (https://aquasecurity.github.io/trivy-operator/latest/docs/crds/). Ressources d'un namespace,
     * listées pour tout le cluster.
     */
    public const TRIVY_RESOURCES = [
        'vulnerabilityreports'  => '/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports',
        'configauditreports'    => '/apis/aquasecurity.github.io/v1alpha1/configauditreports',
        'exposedsecretreports'  => '/apis/aquasecurity.github.io/v1alpha1/exposedsecretreports',
        'rbacassessmentreports' => '/apis/aquasecurity.github.io/v1alpha1/rbacassessmentreports',
    ];

    /**
     * Consommation des pods (#93), donnée par metrics-server : « v1beta1 », servie par les versions
     * installées, puis « v1 », stable depuis Kubernetes 1.37
     * (https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/).
     */
    public const METRICS_RESOURCES = [
        'podmetrics'    => '/apis/metrics.k8s.io/v1beta1/pods',
        'podmetrics_v1' => '/apis/metrics.k8s.io/v1/pods',
    ];

    /** Rapports de Trivy Operator par page : un rapport détaillé peut peser jusqu'à 1,5 Mio. */
    public const TRIVY_PAGE_SIZE = 50;

    /** @var callable(string, array<string, scalar>, array<string, string>): string */
    private $transport;

    private int $requests = 0;

    /**
     * @param string $caCertificate Certificat d'autorité (PEM) du cluster, vide : autorités du système.
     * @param (callable(string, array<string, scalar>, array<string, string>): string)|null $transport
     */
    public function __construct(
        private readonly string $baseUrl,
        #[\SensitiveParameter]
        private readonly string $token,
        string $caCertificate = '',
        ?callable $transport = null,
        private readonly int $pageSize = self::PAGE_SIZE
    ) {
        $this->transport = $transport ?? static function (
            string $url,
            array $query,
            array $headers
        ) use (
            $caCertificate
        ): string {
            return Http::get($url, $query, $headers, KubernetesContext::class, 20, self::caFile($caCertificate));
        };
    }

    /**
     * Requêtes envoyées par ce client (compte rendu).
     */
    public function requests(): int
    {
        return $this->requests;
    }

    /**
     * Version du cluster (« v1.31.4 »), vide si la réponse n'en donne pas.
     *
     * @throws KubernetesException
     */
    public function version(): string
    {
        $data = $this->get('/version', []);

        return is_string($data['gitVersion'] ?? null) ? mb_substr($data['gitVersion'], 0, 64) : '';
    }

    /**
     * Chemin de l'API d'une ressource lue par le plugin (import, revue des droits, Trivy Operator).
     *
     * @param key-of<self::RESOURCES>|key-of<self::RBAC_RESOURCES>|key-of<self::TRIVY_RESOURCES>
     *     |key-of<self::METRICS_RESOURCES> $resource
     */
    public static function pathOf(string $resource): string
    {
        return self::RESOURCES[$resource] ?? self::RBAC_RESOURCES[$resource] ?? self::TRIVY_RESOURCES[$resource]
            ?? self::METRICS_RESOURCES[$resource];
    }

    /**
     * Consommation des pods de tout le cluster.
     *
     * @return list<array<string, mixed>>
     * @throws KubernetesException NOT_FOUND si aucune version de l'API n'existe.
     */
    public function podMetrics(): array
    {
        try {
            return $this->list('podmetrics')['items'];
        } catch (KubernetesException $e) {
            if ($e->getMessage() !== KubernetesException::NOT_FOUND) {
                throw $e;
            }
        }

        return $this->list('podmetrics_v1')['items'];
    }

    /**
     * Liste complète d'une ressource du cluster (toutes les pages).
     *
     * @param key-of<self::RESOURCES>|key-of<self::RBAC_RESOURCES>|key-of<self::TRIVY_RESOURCES>
     *     |key-of<self::METRICS_RESOURCES> $resource
     * @return Page
     * @throws KubernetesException
     */
    public function list(string $resource): array
    {
        $path = self::pathOf($resource);
        // Rapports de Trivy Operator : pages plus petites, sans dépasser la taille donnée au client.
        $limit = isset(self::TRIVY_RESOURCES[$resource])
            ? min($this->pageSize, self::TRIVY_PAGE_SIZE)
            : $this->pageSize;
        $items = [];
        $continue = '';
        for ($page = 1; $page <= self::MAX_PAGES; $page++) {
            $query = ['limit' => $limit] + ($continue !== '' ? ['continue' => $continue] : []);
            $data = $this->get($path, $query);
            if (!array_key_exists('items', $data) || !is_array($data['items'] ?? [])) {
                throw new KubernetesException(KubernetesException::UNEXPECTED);
            }
            foreach ($data['items'] ?? [] as $item) {
                if (is_array($item)) {
                    $items[] = $item;
                }
            }
            $metadata = is_array($data['metadata'] ?? null) ? $data['metadata'] : [];
            $continue = is_string($metadata['continue'] ?? null) ? $metadata['continue'] : '';
            if ($continue === '') {
                return ['items' => $items, 'complete' => true];
            }
        }

        return ['items' => $items, 'complete' => false];
    }

    /**
     * Le compte peut-il lister cette ressource ? Une seule requête (limit=1).
     *
     * @param key-of<self::RESOURCES>|key-of<self::RBAC_RESOURCES>|key-of<self::TRIVY_RESOURCES>
     *     |key-of<self::METRICS_RESOURCES> $resource
     * @throws KubernetesException Toute erreur autre qu'un refus (403).
     */
    public function canList(string $resource): bool
    {
        try {
            $this->get(self::pathOf($resource), ['limit' => 1]);
        } catch (KubernetesException $e) {
            if ($e->getMessage() === KubernetesException::FORBIDDEN) {
                return false;
            }
            throw $e;
        }

        return true;
    }

    /**
     * Fichier temporaire du certificat d'autorité (public, nommé d'après son empreinte), ou null.
     */
    public static function caFile(string $caCertificate): ?string
    {
        $pem = trim($caCertificate);
        if ($pem === '') {
            return null;
        }
        $dir = defined('GLPI_TMP_DIR') ? (string) constant('GLPI_TMP_DIR') : sys_get_temp_dir();
        $file = $dir . '/dockerinventory-k8s-ca-' . hash('sha256', $pem) . '.pem';
        if (!is_file($file)) {
            file_put_contents($file, $pem . "\n", LOCK_EX);
        }

        return $file;
    }

    /**
     * @param array<string, scalar> $query
     * @return array<string, mixed>
     * @throws KubernetesException
     */
    private function get(string $path, array $query): array
    {
        $headers = [
            'Accept'        => 'application/json',
            'Authorization' => 'Bearer ' . $this->token,
        ];
        $this->requests++;
        try {
            $body = ($this->transport)(rtrim($this->baseUrl, '/') . $path, $query, $headers);
        } catch (KubernetesException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw KubernetesException::fromThrowable($e);
        }
        $data = json_decode($body, true);
        if (!is_array($data) || (array_is_list($data) && $data !== [])) {
            throw new KubernetesException(KubernetesException::UNEXPECTED);
        }

        return $data;
    }
}

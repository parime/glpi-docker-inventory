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

namespace GlpiPlugin\Dockerinventory\Sizing;

use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;

/**
 * Lecture de la consommation à la fin d'un import (#93), si la connexion le demande : une seule liste pour
 * un cluster Kubernetes, un relevé par conteneur en marche pour un hôte Docker autonome. L'inventaire est
 * déjà enregistré : un échec ici est noté à part (« metrics ») et ne change ni son contenu ni son état.
 *
 * Un service Swarm n'est pas mesuré : ses tâches tournent sur plusieurs nœuds, et Docker ne donne les
 * statistiques d'un conteneur que sur le sien.
 *
 * @phpstan-import-type Measure from UsageStore
 * @phpstan-import-type Latest from UsageStore
 * @phpstan-type Metrics array{enabled: bool, measured: int, skipped: int, error: string}
 * @phpstan-type Target array{endpoint: int, uids: list<string>}
 */
final class UsageReader
{
    public const DISABLED = ['enabled' => false, 'measured' => 0, 'skipped' => 0, 'error' => ''];

    /** L'API metrics.k8s.io n'existe pas dans ce cluster (metrics-server absent). */
    public const METRICS_ABSENT = 'metrics_absent';
    /** Déclarée, mais son serveur ne répond pas. */
    public const METRICS_UNAVAILABLE = 'metrics_unavailable';
    /** Le compte de service n'a pas le droit de la lire. */
    public const METRICS_FORBIDDEN = 'metrics_forbidden';

    /** Temps total accordé aux relevés d'une connexion Docker, en secondes : l'import n'attend pas plus. */
    public const DOCKER_BUDGET = 15.0;

    /** Conteneurs relevés par passage. */
    public const DOCKER_MAX = 200;

    /**
     * @param array<int, array{key: string, container: string}> $services Service => charge
     *     « nature/namespace/nom » et nom de son conteneur.
     * @param array<string, array<string, mixed>> $podIndex Voir KubernetesMapper::podIndex() (« pods »).
     * @return Metrics
     */
    public static function kubernetes(
        KubernetesClient $client,
        int $connectionId,
        array $services,
        array $podIndex,
        string $now
    ): array {
        $metrics = ['enabled' => true] + self::DISABLED;
        $latest = UsageStore::latest($connectionId);
        $due = array_filter(
            $services,
            static fn (int $id): bool => UsageStore::isDue($latest[$id] ?? null, $now),
            ARRAY_FILTER_USE_KEY
        );
        if ($due === []) {
            return $metrics;
        }
        try {
            $usage = ResourceMapper::podUsage($client->podMetrics());
        } catch (KubernetesException $e) {
            return ['error' => match ($e->getMessage()) {
                KubernetesException::NOT_FOUND    => self::METRICS_ABSENT,
                KubernetesException::SERVER_ERROR => self::METRICS_UNAVAILABLE,
                KubernetesException::FORBIDDEN    => self::METRICS_FORBIDDEN,
                default                           => $e->getMessage(),
            }] + $metrics;
        }
        $measures = [];
        foreach ($due as $serviceId => $service) {
            $namespace = explode('/', $service['key'])[1] ?? '';
            $instances = [];
            foreach ($podIndex[$service['key']]['pods'] ?? [] as $pod) {
                $instances[] = $usage[$namespace . '/' . $pod][$service['container']] ?? null;
            }
            $measure = self::busiest(array_values(array_filter($instances)));
            if ($measure !== null) {
                $measures[$serviceId] = $measure;
            }
        }
        UsageStore::record($connectionId, $measures, $latest, $now);

        return ['measured' => count($measures)] + $metrics;
    }

    /**
     * @param array<int, Target> $services Service => conteneurs en marche.
     * @return Metrics
     */
    public static function docker(PortainerClient $client, int $connectionId, array $services, string $now): array
    {
        $metrics = ['enabled' => true] + self::DISABLED;
        $latest = UsageStore::latest($connectionId);
        // Les services mesurés il y a le plus longtemps d'abord : si le temps manque, c'est leur tour ensuite.
        uksort($services, static fn (int $a, int $b): int
            => [$latest[$a]['last_at'] ?? '', $a] <=> [$latest[$b]['last_at'] ?? '', $b]);
        $end = microtime(true) + self::DOCKER_BUDGET;
        $count = 0;
        $measures = [];
        foreach ($services as $serviceId => $service) {
            $last = $latest[$serviceId] ?? null;
            if ($service['uids'] === [] || !UsageStore::isDue($last, $now)) {
                continue;
            }
            $instances = $counters = [];
            foreach ($service['uids'] as $uid) {
                if ($metrics['error'] !== '' || $count >= self::DOCKER_MAX || microtime(true) >= $end) {
                    // Service relevé en partie : pas de mesure, son instance la plus chargée peut manquer.
                    $metrics['skipped']++;
                    continue 2;
                }
                $count++;
                try {
                    $sample = ResourceMapper::dockerSample($client->containerStats($service['endpoint'], $uid));
                } catch (PortainerException $e) {
                    if ($e->getMessage() !== PortainerException::NOT_FOUND) {
                        $metrics['error'] = $e->getMessage();
                        $metrics['skipped']++;
                        continue 2;
                    }
                    $sample = null;
                }
                if ($sample === null) {
                    continue;
                }
                $short = substr($uid, 0, 12);
                $before = $last['counters'][$short] ?? null;
                $counters[$short] = [$sample['cpu_total'], $sample['read_at']];
                $instances[] = [
                    'cpu' => $before === null ? null : ResourceMapper::cpuBetween(
                        (int) $before[0],
                        (float) $before[1],
                        $sample['cpu_total'],
                        $sample['read_at']
                    ),
                    'mem' => $sample['mem'],
                ];
            }
            $measure = self::busiest($instances);
            if ($measure !== null) {
                $measures[$serviceId] = $measure + ['counters' => $counters];
            }
        }
        UsageStore::record($connectionId, $measures, $latest, $now);

        return ['measured' => count($measures)] + $metrics;
    }

    /**
     * Plus haute valeur de chaque ressource parmi les instances d'un service.
     *
     * @param list<array{cpu: int|null, mem: int}> $instances
     * @return array{cpu: int|null, mem: int}|null
     */
    private static function busiest(array $instances): ?array
    {
        if ($instances === []) {
            return null;
        }
        $cpus = array_filter(array_column($instances, 'cpu'), static fn (?int $cpu): bool => $cpu !== null);

        return [
            'cpu' => $cpus === [] ? null : max($cpus),
            'mem' => max(array_column($instances, 'mem')),
        ];
    }
}

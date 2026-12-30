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

/**
 * Réservations, limites et consommation d'un conteneur (#93), depuis les réponses de Kubernetes, de Docker
 * et de Portainer. Fonctions pures, sans GLPI. Processeur en microcœurs (1 cœur = 1 000 000), mémoire en
 * octets ; null : valeur absente, donc ni réservation ni limite.
 *
 * Champs, d'après les documentations officielles :
 * - Kubernetes : spec.containers[].resources.{requests,limits}.{cpu,memory} ; sans « request » mais avec
 *   une limite, Kubernetes réserve la limite
 *   (https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/) ;
 * - metrics.k8s.io, PodMetrics : containers[].usage.{cpu,memory}
 *   (https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/) ;
 * - Docker : TaskTemplate.Resources.{Limits,Reservations}.{NanoCPUs,MemoryBytes} d'un service Swarm,
 *   HostConfig.{NanoCpus,CpuQuota,CpuPeriod,Memory,MemoryReservation} d'un conteneur, et
 *   /containers/{id}/stats (https://docs.docker.com/reference/api/engine/version/v1.47/).
 *
 * @phpstan-type Reserved array{cpu_request: int|null, cpu_limit: int|null, mem_request: int|null,
 *     mem_limit: int|null}
 * @phpstan-type Usage array{cpu: int|null, mem: int}
 * @phpstan-type DockerSample array{cpu_total: int, read_at: float, mem: int}
 */
final class ResourceMapper
{
    public const CORE = 1000000;

    /** Période du quota de processeur de Docker par défaut, en microsecondes. */
    private const CPU_PERIOD = 100000;

    private const SUFFIXES = [
        ''   => 1.0, 'n' => 1e-9, 'u' => 1e-6, 'm' => 1e-3,
        'k'  => 1e3, 'M' => 1e6, 'G' => 1e9, 'T' => 1e12, 'P' => 1e15, 'E' => 1e18,
        'Ki' => 1024.0, 'Mi' => 1048576.0, 'Gi' => 1073741824.0, 'Ti' => 1099511627776.0,
        'Pi' => 1125899906842624.0, 'Ei' => 1152921504606846976.0,
    ];

    /**
     * Quantité de Kubernetes (« 250m », « 128Mi », « 9559630n », « 1e3 ») ; null si illisible ou négative
     * (https://kubernetes.io/docs/reference/kubernetes-api/common-definitions/quantity/).
     */
    public static function quantity(mixed $value): ?float
    {
        if (is_int($value) || is_float($value)) {
            return $value >= 0 ? (float) $value : null;
        }
        $pattern = '/^\+?(\d+(?:\.\d*)?|\.\d+)(?:([eE][+-]?\d{1,2})|([numkMGTPE]|[KMGTPE]i))?$/';
        if (!is_string($value) || preg_match($pattern, trim($value), $m) !== 1) {
            return null;
        }

        return (float) ($m[1] . ($m[2] ?? '')) * self::SUFFIXES[$m[3] ?? ''];
    }

    /**
     * @param array<mixed> $container Conteneur du modèle de pod.
     * @return Reserved
     */
    public static function fromPodContainer(array $container): array
    {
        $resources = self::arr($container['resources'] ?? null);
        $limits = self::arr($resources['limits'] ?? null);
        $requests = self::arr($resources['requests'] ?? null);
        $cpuLimit = self::positive(self::quantity($limits['cpu'] ?? null), self::CORE);
        $memLimit = self::positive(self::quantity($limits['memory'] ?? null));

        return [
            'cpu_request' => self::positive(self::quantity($requests['cpu'] ?? null), self::CORE) ?? $cpuLimit,
            'cpu_limit'   => $cpuLimit,
            'mem_request' => self::positive(self::quantity($requests['memory'] ?? null)) ?? $memLimit,
            'mem_limit'   => $memLimit,
        ];
    }

    /**
     * @param array<mixed> $service Élément de GET /services de Docker.
     * @return Reserved
     */
    public static function fromSwarmService(array $service): array
    {
        $template = self::arr(self::arr($service['Spec'] ?? null)['TaskTemplate'] ?? null);
        $resources = self::arr($template['Resources'] ?? null);
        $limits = self::arr($resources['Limits'] ?? null);
        $reservations = self::arr($resources['Reservations'] ?? null);

        return [
            'cpu_request' => self::nano($reservations['NanoCPUs'] ?? null),
            'cpu_limit'   => self::nano($limits['NanoCPUs'] ?? null),
            'mem_request' => self::positive(self::quantity($reservations['MemoryBytes'] ?? null)),
            'mem_limit'   => self::positive(self::quantity($limits['MemoryBytes'] ?? null)),
        ];
    }

    /**
     * Docker ne réserve pas de processeur pour un conteneur : CpuShares n'est qu'un poids relatif.
     *
     * @param array<mixed> $inspect Réponse de GET /containers/{id}/json.
     * @return Reserved
     */
    public static function fromContainerInspect(array $inspect): array
    {
        $host = self::arr($inspect['HostConfig'] ?? null);
        $cpuLimit = self::nano($host['NanoCpus'] ?? null);
        $quota = self::positive(self::quantity($host['CpuQuota'] ?? null));
        if ($cpuLimit === null && $quota !== null) {
            $period = self::positive(self::quantity($host['CpuPeriod'] ?? null)) ?? self::CPU_PERIOD;
            $cpuLimit = (int) round($quota / $period * self::CORE);
        }

        return [
            'cpu_request' => null,
            'cpu_limit'   => $cpuLimit,
            'mem_request' => self::positive(self::quantity($host['MemoryReservation'] ?? null)),
            'mem_limit'   => self::positive(self::quantity($host['Memory'] ?? null)),
        ];
    }

    /**
     * Consommation par pod et par conteneur, d'une liste PodMetrics.
     *
     * @param list<array<string, mixed>> $items
     * @return array<string, array<string, Usage>> « namespace/pod » => conteneur => consommation.
     */
    public static function podUsage(array $items): array
    {
        $usage = [];
        foreach ($items as $item) {
            $metadata = self::arr($item['metadata'] ?? null);
            $pod = self::str($metadata['namespace'] ?? null) . '/' . self::str($metadata['name'] ?? null);
            foreach (self::arr($item['containers'] ?? null) as $container) {
                $container = self::arr($container);
                $values = self::arr($container['usage'] ?? null);
                $cpu = self::quantity($values['cpu'] ?? null);
                $mem = self::quantity($values['memory'] ?? null);
                $name = self::str($container['name'] ?? null);
                if ($name !== '' && $mem !== null) {
                    $usage[$pod][$name] = [
                        'cpu' => $cpu === null ? null : (int) round($cpu * self::CORE),
                        'mem' => (int) $mem,
                    ];
                }
            }
        }

        return $usage;
    }

    /**
     * Compteurs d'un conteneur Docker ; mémoire utilisée comme la calcule la documentation : « usage »
     * moins « stats.cache » (cgroup v1) ou « stats.inactive_file » (cgroup v2). Null pour un conteneur
     * arrêté ou une réponse sans mémoire.
     *
     * @param array<mixed> $stats Réponse de GET /containers/{id}/stats?stream=false&one-shot=true.
     * @return DockerSample|null
     */
    public static function dockerSample(array $stats): ?array
    {
        $memory = self::arr($stats['memory_stats'] ?? null);
        $usage = self::quantity($memory['usage'] ?? null);
        $cpu = self::quantity(
            self::arr(self::arr($stats['cpu_stats'] ?? null)['cpu_usage'] ?? null)['total_usage'] ?? null
        );
        try {
            $read = new \DateTimeImmutable(self::str($stats['read'] ?? null) ?: '@0');
        } catch (\Exception) {
            return null;
        }
        if ($usage === null || $usage <= 0 || $cpu === null || $read->getTimestamp() <= 0) {
            return null;
        }
        $detail = self::arr($memory['stats'] ?? null);
        $cache = self::quantity($detail['cache'] ?? $detail['inactive_file'] ?? 0) ?? 0.0;

        return [
            'cpu_total' => (int) $cpu,
            'read_at'   => (float) $read->format('U.u'),
            'mem'       => (int) max(0, $usage - $cache),
        ];
    }

    /**
     * Processeur moyen entre deux relevés du compteur (nanosecondes cumulées), en microcœurs ; null si le
     * conteneur a redémarré entre-temps (compteur reparti de zéro) ou si les relevés se suivent de trop près.
     */
    public static function cpuBetween(int $before, float $beforeAt, int $after, float $afterAt): ?int
    {
        $seconds = $afterAt - $beforeAt;

        return $seconds < 1.0 || $after < $before ? null : (int) round(($after - $before) / 1000 / $seconds);
    }

    /**
     * @param Reserved $reserved
     */
    public static function encode(array $reserved): string
    {
        return (string) json_encode($reserved);
    }

    /**
     * @return Reserved|null Null : réservations jamais lues pour ce service.
     */
    public static function decode(string $json): ?array
    {
        $data = json_decode($json, true);
        if (!is_array($data)) {
            return null;
        }
        $value = static fn (string $key): ?int => is_int($data[$key] ?? null) ? $data[$key] : null;

        return [
            'cpu_request' => $value('cpu_request'),
            'cpu_limit'   => $value('cpu_limit'),
            'mem_request' => $value('mem_request'),
            'mem_limit'   => $value('mem_limit'),
        ];
    }

    private static function nano(mixed $value): ?int
    {
        return self::positive(self::quantity($value), 0.001);
    }

    /**
     * Zéro vaut « absent » : Docker écrit 0 quand rien n'est fixé.
     */
    private static function positive(?float $value, float $factor = 1.0): ?int
    {
        $result = $value === null ? 0 : (int) round($value * $factor);

        return $result > 0 ? $result : null;
    }

    /**
     * @return array<mixed>
     */
    private static function arr(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }

    private static function str(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }
}

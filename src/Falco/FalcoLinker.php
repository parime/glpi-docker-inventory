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

namespace GlpiPlugin\Dockerinventory\Falco;

use GlpiPlugin\Dockerinventory\Wud\WudMapper;

/**
 * Service d'une alerte de Falco (#202). Fonctions pures, sans GLPI.
 *
 * Dans l'ordre : identifiant du conteneur, nom du conteneur, service Swarm d'après le nom de la tâche,
 * pod Kubernetes (namespace et nom donné par sa charge de travail), enfin image seule, quand un seul
 * service la fait tourner. L'image et le nom du conteneur départagent ; s'il reste plusieurs services,
 * l'alerte n'est rattachée à aucun plutôt qu'au mauvais.
 *
 * @phpstan-type LinkService array{id: int, name: string, kind: string, stack_name: string, service_uid: string,
 *     image: string, container_uids: list<string>, container_names: list<string>}
 * @phpstan-type Origin array{container_uid: string, container_name: string, image: string,
 *     namespace: string, pod: string}
 */
final class FalcoLinker
{
    public const METHOD_CONTAINER = 'container';
    public const METHOD_TASK = 'task';
    public const METHOD_POD = 'pod';
    /** Probable seulement. */
    public const METHOD_IMAGE = 'image';
    public const METHODS = [self::METHOD_CONTAINER, self::METHOD_TASK, self::METHOD_POD, self::METHOD_IMAGE];

    /** Identifiant abrégé du conteneur donné par Falco. */
    private const SHORT_ID = 12;

    /**
     * Fin du nom d'un pod, selon la charge de travail qui l'a créé :
     * https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#pod-template-hash-label
     * https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#ordinal-index
     */
    private const POD_SUFFIXES = [
        'deployment'  => '-[a-z0-9]{1,10}-[a-z0-9]{5}',
        'daemonset'   => '-[a-z0-9]{5}',
        'statefulset' => '-\d+',
        'cronjob'     => '-\d+-[a-z0-9]{5}',
    ];

    /**
     * @param Origin $origin
     * @param array<int, LinkService> $services Services actifs, par identifiant.
     * @return array{id: int, method: string} `id` : 0 sans service, ou avec plusieurs possibles.
     */
    public static function match(array $origin, array $services): array
    {
        if ($origin['namespace'] !== '') {
            $services = array_filter(
                $services,
                static fn (array $s): bool => self::kind($s) !== '' && $s['stack_name'] === $origin['namespace']
            );
            $byPod = array_filter($services, static fn (array $s): bool => self::ownsPod($s, $origin['pod']));

            return self::choose([self::METHOD_POD => $byPod, self::METHOD_IMAGE => $services], $origin);
        }
        $uid = strtolower($origin['container_uid']);
        $name = $origin['container_name'];
        $task = WudMapper::serviceFromTaskName($name);
        $byUid = strlen($uid) < self::SHORT_ID ? [] : array_filter(
            $services,
            static fn (array $s): bool => array_filter(
                $s['container_uids'],
                static fn (string $known): bool => str_starts_with($known, $uid)
            ) !== []
        );
        // Un nom se retrouve d'un hôte à l'autre : il ne suffit pas si l'image est une autre.
        $docker = array_filter($services, static fn (array $s): bool => self::kind($s) === ''
            && ($s['image'] === '' || $origin['image'] === '' || self::sameImage($s, $origin)));
        $byName = $name === '' ? [] : array_filter(
            $docker,
            static fn (array $s): bool => in_array($name, $s['container_names'], true)
        );
        $byTask = $task === '' ? [] : array_filter($docker, static fn (array $s): bool => $s['name'] === $task);

        return self::choose([
            self::METHOD_CONTAINER => $byUid !== [] ? $byUid : $byName,
            self::METHOD_TASK      => $byTask,
            self::METHOD_IMAGE     => $services,
        ], $origin);
    }

    /**
     * @param array<string, array<int, LinkService>> $steps Services possibles de chaque méthode.
     * @param Origin $origin
     * @return array{id: int, method: string}
     */
    private static function choose(array $steps, array $origin): array
    {
        $sameImage = static fn (array $s): bool => self::sameImage($s, $origin);
        foreach ($steps as $method => $candidates) {
            if ($method === self::METHOD_IMAGE) {
                $candidates = array_filter($candidates, $sameImage);
            }
            if ($candidates === []) {
                continue;
            }
            // Plusieurs conteneurs dans un pod, même nom sur deux hôtes : nom puis image départagent.
            foreach (
                [
                    static fn (array $s): bool => in_array($origin['container_name'], $s['container_names'], true),
                    $sameImage,
                ] as $criterion
            ) {
                $narrowed = array_filter($candidates, $criterion);
                $candidates = $narrowed === [] ? $candidates : $narrowed;
            }

            return count($candidates) === 1
                ? ['id' => (int) array_key_first($candidates), 'method' => $method]
                : ['id' => 0, 'method' => ''];
        }

        return ['id' => 0, 'method' => ''];
    }

    /**
     * @param LinkService $service
     * @param Origin $origin
     */
    private static function sameImage(array $service, array $origin): bool
    {
        return WudMapper::sameImage(
            WudMapper::referenceKey($service['image']),
            WudMapper::referenceKey($origin['image'])
        );
    }

    /**
     * Charge de travail Kubernetes du service, d'après son identifiant « k8s/nature/namespace/nom/... ».
     *
     * @param LinkService $service
     */
    private static function kind(array $service): string
    {
        $parts = explode('/', $service['service_uid']);

        return $parts[0] === 'k8s' && count($parts) >= 4 ? $parts[1] : '';
    }

    /**
     * @param LinkService $service
     */
    private static function ownsPod(array $service, string $pod): bool
    {
        $suffix = self::POD_SUFFIXES[self::kind($service)] ?? null;
        $workload = explode('/', $service['service_uid'])[3] ?? '';

        return $suffix !== null && $pod !== '' && $workload !== ''
            && preg_match('#^' . preg_quote($workload, '#') . $suffix . '$#D', $pod) === 1;
    }
}

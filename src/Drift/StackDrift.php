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

namespace GlpiPlugin\Dockerinventory\Drift;

use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;

/**
 * Dérive des services d'un environnement Portainer (#87) : lit une fois le fichier de chaque stack
 * gérée par Portainer, puis le compare à chacun de ses services. Lecture seule ; un fichier illisible
 * n'empêche pas l'import, ses services sont « non vérifiés » avec la raison.
 *
 * API Portainer (https://docs.portainer.io/api/docs) :
 * - GET /api/stacks/{id}/file => {"StackFileContent": "..."} ; 403 sans accès à la stack, 409 si les
 *   réglages Git ont changé depuis le déploiement :
 *   https://github.com/portainer/portainer/blob/develop/api/http/handler/stacks/stack_file.go
 * - stack (GET /api/stacks) : Id, Name, Env[].{name, value}, AdditionalFiles[], Status (1 active,
 *   2 arrêtée, 3 en déploiement, 4 en erreur) :
 *   https://github.com/portainer/portainer/blob/develop/api/portainer.go
 * API Docker Engine (https://docs.docker.com/reference/api/engine/) : Spec.ContainerSpec.Image des
 * tâches, Spec.TaskTemplate.RestartPolicy.Condition des services.
 *
 * Le contenu du fichier et les variables de la stack restent en mémoire le temps de la lecture ; seuls
 * l'image, l'étiquette, l'empreinte et les réplicas en sont gardés (ComposeFile).
 *
 * @phpstan-import-type Actual from DriftComparator
 * @phpstan-type Assessment array{drift_status: string, drift: string}
 */
final class StackDrift
{
    /** Service ou conteneur hors de toute stack : aucun fichier à comparer. */
    public const NO_STACK = 'no_stack';

    /** Stack déployée hors Portainer : il n'en a pas le fichier. */
    public const EXTERNAL_STACK = 'external_stack';

    public const FILE_FORBIDDEN = 'file_forbidden';
    public const FILE_UNREADABLE = 'file_unreadable';

    /** Plusieurs fichiers, ou « include » : Portainer n'en donne qu'un. */
    public const SEVERAL_FILES = 'several_files';

    /** Déploiement en cours pendant la lecture. */
    public const DEPLOYING = 'deploying';

    /** Service en place, absent du fichier de sa stack. */
    public const NOT_DECLARED = 'not_declared';

    private const STATUS_INACTIVE = 2;
    private const STATUS_DEPLOYING = 3;

    /** @var array<string, array{file: ComposeFile|null, reason: string, stopped: bool, seen: list<string>}> */
    private array $stacks = [];

    public function __construct(private readonly PortainerClient $client, private readonly bool $swarm)
    {
    }

    /**
     * Lit le fichier d'une stack gérée par Portainer.
     *
     * @param array<string, mixed> $stack Stack telle que renvoyée par /api/stacks.
     */
    public function read(#[\SensitiveParameter] array $stack): void
    {
        $file = null;
        $reason = '';
        $status = (int) ($stack['Status'] ?? 0);
        if ($status === self::STATUS_DEPLOYING) {
            $reason = self::DEPLOYING;
        } elseif (($stack['AdditionalFiles'] ?? []) !== [] && $stack['AdditionalFiles'] !== null) {
            $reason = self::SEVERAL_FILES;
        } else {
            try {
                $file = ComposeFile::parse(
                    $this->client->stackFile((int) $stack['Id']),
                    self::variables($stack['Env'] ?? null),
                    $this->swarm
                );
                $reason = $file === null ? ComposeFile::INVALID : '';
            } catch (PortainerException $e) {
                $reason = $e->getMessage() === PortainerException::FORBIDDEN
                    ? self::FILE_FORBIDDEN : self::FILE_UNREADABLE;
            }
        }
        $this->stacks[self::key((string) $stack['Name'])] = [
            'file'    => $file,
            'reason'  => $reason,
            'stopped' => $status === self::STATUS_INACTIVE,
            'seen'    => [],
        ];
    }

    /**
     * Compare un service à sa déclaration.
     *
     * @param string $name Nom du service dans le fichier (sans le préfixe de la stack Swarm).
     * @param Actual $actual
     * @return Assessment
     */
    public function assess(string $stackName, string $name, array $actual): array
    {
        if ($stackName === '') {
            return self::unverified(self::NO_STACK);
        }
        $key = self::key($stackName);
        if (!isset($this->stacks[$key])) {
            return self::unverified(self::EXTERNAL_STACK);
        }
        $this->stacks[$key]['seen'][] = $name;
        ['file' => $file, 'reason' => $reason] = $this->stacks[$key];
        if ($file === null) {
            return self::unverified($reason);
        }
        if (!isset($file->services[$name])) {
            return $file->complete
                ? self::encode(DriftComparator::STATUS_DRIFT, self::NOT_DECLARED, [])
                : self::unverified(self::SEVERAL_FILES);
        }
        $items = DriftComparator::compare($file->services[$name], $actual);

        return self::encode(DriftComparator::status($items), '', $items);
    }

    /**
     * Services déclarés dans le fichier mais absents de ce qui est en place, une fois tous les services
     * de l'environnement comparés. Aucun pour une stack arrêtée volontairement ou un fichier illisible.
     *
     * @return list<string>
     */
    public function missing(string $stackName): array
    {
        $stack = $this->stacks[self::key($stackName)] ?? null;
        if ($stack === null || $stack['file'] === null || $stack['stopped']) {
            return [];
        }
        $missing = [];
        foreach ($stack['file']->services as $name => $declared) {
            $expected = !$declared['optional']
                && ($declared['replicas'] > 0 || $declared['mode'] === ComposeFile::MODE_GLOBAL);
            if ($expected && !in_array((string) $name, $stack['seen'], true)) {
                $missing[] = (string) $name;
            }
        }

        return $missing;
    }

    /**
     * Nom d'un service Swarm dans le fichier : « docker stack deploy » le préfixe du nom de la stack.
     */
    public static function shortName(string $stackName, string $name): string
    {
        $prefix = $stackName . '_';

        return $stackName !== '' && str_starts_with($name, $prefix) ? substr($name, strlen($prefix)) : $name;
    }

    /**
     * Images des tâches en cours, par service : pendant une mise à jour bloquée, elles diffèrent de
     * celle du service.
     *
     * @param list<mixed> $tasks Tâches renvoyées par /docker/tasks.
     * @return array<string, list<string>>
     */
    public static function runningImages(array $tasks): array
    {
        $images = [];
        foreach ($tasks as $task) {
            $image = $task['Spec']['ContainerSpec']['Image'] ?? null;
            $service = $task['ServiceID'] ?? null;
            if (($task['Status']['State'] ?? null) === 'running' && is_string($image) && is_string($service)) {
                $images[$service][] = $image;
            }
        }

        return array_map(static fn (array $list): array => array_values(array_unique($list)), $images);
    }

    /**
     * Ce qui tourne pour un service Swarm.
     *
     * @param array<string, mixed> $service Service tel que renvoyé par /docker/services.
     * @param array<string, mixed> $mapped PortainerMapper::mapService().
     * @param list<string> $images runningImages() du service ; vide : l'image du service.
     * @return Actual
     */
    public static function swarmActual(#[\SensitiveParameter] array $service, array $mapped, array $images): array
    {
        $condition = $service['Spec']['TaskTemplate']['RestartPolicy']['Condition'] ?? '';

        return [
            'images'   => $images !== [] ? $images : [self::reference($mapped)],
            'replicas' => $mapped['replicas'],
            'running'  => $mapped['running_replicas'],
            'one_shot' => in_array($condition, ['none', 'on-failure'], true),
        ];
    }

    /**
     * Ce qui tourne pour un service Compose : images de ses conteneurs en cours, de tous à défaut.
     *
     * @param array<string, mixed> $service PortainerMapper::groupContainers().
     * @param list<array<string, mixed>> $containers Conteneurs du service (PortainerMapper::mapContainer()).
     * @return Actual
     */
    public static function composeActual(array $service, array $containers): array
    {
        $running = array_filter($containers, static fn (array $c): bool => $c['state'] === 'running');

        return [
            'images'   => array_values(array_unique(array_map(
                self::reference(...),
                array_values($running !== [] ? $running : $containers)
            ))),
            'replicas' => $service['replicas'],
            'running'  => $service['running_replicas'],
            'one_shot' => preg_match('/(?:^|, )(?:no|on-failure)/', (string) $service['restart_policy']) === 1,
        ];
    }

    /**
     * @param array<string, mixed> $image
     */
    private static function reference(array $image): string
    {
        if ($image['image'] === '') {
            return '';
        }

        return $image['image']
            . ($image['tag'] !== '' ? ':' . $image['tag'] : '')
            . ($image['digest'] !== '' ? '@' . $image['digest'] : '');
    }

    /**
     * @return array<string, string>
     */
    private static function variables(#[\SensitiveParameter] mixed $pairs): array
    {
        $variables = [];
        foreach (is_array($pairs) ? $pairs : [] as $pair) {
            if (is_array($pair) && is_scalar($pair['name'] ?? null) && is_scalar($pair['value'] ?? null)) {
                $variables[(string) $pair['name']] = (string) $pair['value'];
            }
        }

        return $variables;
    }

    /**
     * Portainer donne au projet Compose le nom de la stack en minuscules.
     */
    private static function key(string $stackName): string
    {
        return strtolower($stackName);
    }

    /**
     * @return Assessment
     */
    private static function unverified(string $reason): array
    {
        return self::encode(DriftComparator::STATUS_UNVERIFIED, $reason, []);
    }

    /**
     * @param list<array<string, string>> $items
     * @return Assessment
     */
    private static function encode(string $status, string $reason, array $items): array
    {
        return [
            'drift_status' => $status,
            'drift'        => (string) json_encode(['reason' => $reason, 'items' => $items]),
        ];
    }
}

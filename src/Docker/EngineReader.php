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

namespace GlpiPlugin\Dockerinventory\Docker;

/**
 * Ce que l'import lit d'une source Docker : Portainer (plusieurs environnements) ou un moteur joint
 * directement (un seul, #79). Uniquement des lectures.
 */
interface EngineReader
{
    /**
     * Environnements, à la forme de Portainer : Id, Name, Type, Status, URL.
     *
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function endpoints(): array;

    /**
     * Stacks gérées par Portainer ; aucune pour un moteur joint directement.
     *
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function stacks(): array;

    /**
     * Fichier Compose d'une stack gérée par Portainer.
     *
     * @throws EngineException
     */
    public function stackFile(int $stackId): string;

    /**
     * Services Swarm ; erreur NOT_SWARM hors d'un gestionnaire Swarm.
     *
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function services(int $endpointId): array;

    /**
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function nodes(int $endpointId): array;

    /**
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function tasks(int $endpointId): array;

    /**
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function networks(int $endpointId): array;

    /**
     * @return array<string, mixed>
     * @throws EngineException
     */
    public function info(int $endpointId): array;

    /**
     * Après info() : erreur qui a empêché de reconnaître le moteur, ou null.
     */
    public function versionFailure(int $endpointId): ?EngineException;

    /**
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function containers(int $endpointId): array;

    /**
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    public function images(int $endpointId): array;

    /**
     * @return array<string, mixed>
     * @throws EngineException
     */
    public function container(int $endpointId, string $containerId): array;

    /**
     * @return array<string, mixed>
     * @throws EngineException
     */
    public function containerStats(int $endpointId, string $containerId): array;
}

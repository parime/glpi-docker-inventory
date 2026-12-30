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

use GlpiPlugin\Dockerinventory\Compat\ClientIdentity;
use GlpiPlugin\Dockerinventory\Compat\Http;

/**
 * Lecture seule d'un moteur Docker ou Podman joint directement (#79), en TLS avec certificat client ou derrière un
 * proxy en lecture. Uniquement des GET :
 * - /version et /info ;
 * - hôte seul : /containers/json, /containers/{id}/json, /images/json, et /containers/{id}/stats si la
 *   connexion mesure la consommation ;
 * - gestionnaire Swarm : /services, /nodes, /tasks, /networks.
 * Chemins sans numéro de version, comme le relais de Portainer : le moteur répond avec sa version
 * courante (https://docs.docker.com/reference/api/engine/#versioned-api-and-sdk).
 *
 * Le moteur est présenté à l'import comme l'unique environnement d'un Portainer (ENDPOINT_ID).
 *
 * Podman sert la même API (https://docs.podman.io/en/latest/markdown/podman-system-service.1.html). Ce qui
 * diffère :
 * - /version le nomme dans Components[] ; sa version n'est pas celle d'un Docker Engine
 *   (https://github.com/containers/podman/blob/v5.7.0/pkg/api/handlers/compat/version.go) ;
 * - l'identifiant donné par /info change à chaque appel
 *   (https://github.com/containers/podman/blob/v5.7.0/pkg/api/handlers/compat/info.go) ;
 * - pas de Swarm ;
 * - chaque pod a un conteneur technique sans image (EngineCalls::containers()).
 */
final class EngineClient implements EngineReader
{
    use EngineCalls {
        services as private readServices;
        info as private readInfo;
    }

    /** Identifiant fixe de l'unique environnement. */
    public const ENDPOINT_ID = 1;

    /** Nom placé devant la version d'un Podman, « Podman 5.7.0 ». */
    public const PODMAN = 'Podman';

    private const PODMAN_COMPONENT = 'Podman Engine';

    /** Type « Docker local » de Portainer (PortainerMapper::DOCKER_ENDPOINT_TYPES). */
    private const ENDPOINT_TYPE = 1;

    /** @var callable(string, array<string, scalar>, array<string, string>): string */
    private $transport;

    /** @var array<string, mixed>|null */
    private ?array $info = null;

    /** @var array{product: string, version: string, api: string}|null */
    private ?array $version = null;

    /**
     * @param string $name Nom donné à l'environnement (celui de la connexion).
     * @param string|null $caFile Fichier PEM des autorités acceptées (null : celles du système).
     * @param (callable(string, array<string, scalar>, array<string, string>): string)|null $transport
     */
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $name,
        ?string $caFile = null,
        #[\SensitiveParameter]
        ?ClientIdentity $identity = null,
        ?callable $transport = null
    ) {
        $this->transport = $transport ?? static fn (string $url, array $query, array $headers): string
            => Http::get($url, $query, $headers, DockerContext::class, 15, $caFile, 0, $identity);
    }

    public function endpoints(): array
    {
        $this->info(self::ENDPOINT_ID);

        return [[
            'Id'     => self::ENDPOINT_ID,
            'Name'   => $this->name,
            'Type'   => self::ENDPOINT_TYPE,
            'Status' => 1,
            'URL'    => $this->baseUrl,
        ]];
    }

    public function stacks(): array
    {
        return [];
    }

    public function stackFile(int $stackId): string
    {
        throw new EngineException(EngineException::NOT_FOUND);
    }

    /**
     * Services Swarm. Hors d'un gestionnaire, NOT_SWARM sans appel : un proxy limité aux lectures d'un
     * hôte seul refuserait /services (403).
     */
    public function services(int $endpointId): array
    {
        if (!$this->isSwarmManager()) {
            throw new EngineException(EngineException::NOT_SWARM);
        }

        return $this->readServices($endpointId);
    }

    /**
     * Informations du moteur, lues une fois. Son identifiant n'est pas gardé : une connexion ne décrit
     * qu'un hôte, reconnu par son environnement. La version d'un Podman est précédée de son nom.
     */
    public function info(int $endpointId): array
    {
        if ($this->info === null) {
            $info = $this->readInfo($endpointId);
            if (!isset($info['ServerVersion'])) {
                throw $this->unexpected();
            }
            unset($info['ID']);
            if ($this->isPodman()) {
                $info['ServerVersion'] = self::PODMAN . ' ' . self::str($info['ServerVersion']);
            }
            $this->info = $info;
        }

        return $this->info;
    }

    /**
     * Nom et version du moteur, version de son API ; lus une fois.
     *
     * @return array{product: string, version: string, api: string}
     * @throws EngineException
     */
    public function version(): array
    {
        if ($this->version === null) {
            $data = $this->getObject('/version');
            $components = is_array($data['Components'] ?? null) ? $data['Components'] : [];
            $this->version = [
                'product' => in_array(self::PODMAN_COMPONENT, array_column($components, 'Name'), true)
                    ? self::PODMAN
                    : 'Docker',
                'version' => self::str($data['Version'] ?? null),
                'api'     => self::str($data['ApiVersion'] ?? null),
            ];
        }

        return $this->version;
    }

    /**
     * Un proxy qui refuse /version n'empêche pas la lecture : le moteur est alors tenu pour un Docker.
     */
    private function isPodman(): bool
    {
        try {
            return $this->version()['product'] === self::PODMAN;
        } catch (EngineException $e) {
            if (in_array($e->getMessage(), [EngineException::FORBIDDEN, EngineException::NOT_FOUND], true)) {
                return false;
            }
            throw $e;
        }
    }

    /**
     * Le moteur est-il un gestionnaire Swarm, seul à répondre à /services ?
     */
    public function isSwarmManager(): bool
    {
        return ($this->swarm()['ControlAvailable'] ?? false) === true;
    }

    /**
     * Membre d'un cluster Swarm sans en être gestionnaire : les services du cluster ne se lisent que
     * depuis un gestionnaire.
     */
    public function isSwarmWorker(): bool
    {
        return ($this->swarm()['LocalNodeState'] ?? '') === 'active' && !$this->isSwarmManager();
    }

    /**
     * @return array<string, mixed>
     */
    private function swarm(): array
    {
        $swarm = $this->info(self::ENDPOINT_ID)['Swarm'] ?? null;

        return is_array($swarm) ? $swarm : [];
    }

    private function enginePath(int $endpointId): string
    {
        return '';
    }

    private function unexpected(): EngineException
    {
        return new EngineException(EngineException::UNEXPECTED);
    }

    /**
     * @param array<string, scalar> $query
     * @return array<mixed>
     * @throws EngineException
     */
    private function get(string $path, array $query): array
    {
        try {
            $body = ($this->transport)($this->baseUrl . $path, $query, ['Accept' => 'application/json']);
        } catch (\Throwable $e) {
            if (Http::statusOf($e) === 0 && Http::isCertificateError($e)) {
                throw new EngineException(EngineException::CERTIFICATE);
            }
            throw EngineException::fromThrowable($e);
        }
        $data = json_decode($body, true);
        if (!is_array($data)) {
            throw $this->unexpected();
        }

        return $data;
    }

    private static function str(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }
}

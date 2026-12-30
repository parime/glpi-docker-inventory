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

namespace GlpiPlugin\Dockerinventory\Portainer;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Docker\EngineCalls;
use GlpiPlugin\Dockerinventory\Docker\EngineException;
use GlpiPlugin\Dockerinventory\Docker\EngineReader;

/**
 * Lecture seule de l'API Portainer : uniquement des requêtes GET, authentifiées par l'en-tête
 * X-API-Key (jeton d'accès d'un utilisateur Portainer dédié, aux droits minimaux).
 *
 * Le transport est injectable (tests sans réseau) ; par défaut Compat\Http::get(), qui passe par
 * le client HTTP de GLPI (proxy, réseaux privés refusés en GLPI 12 sauf contexte autorisé) et ne
 * suit aucune redirection. Les lectures de l'API Docker relayée, sous /api/endpoints/{id}/docker
 * (https://docs.portainer.io/api/examples), sont dans Docker\EngineCalls.
 */
final class PortainerClient implements EngineReader
{
    use EngineCalls {
        services as private readServices;
    }

    /** @var callable(string, array<string, scalar>, array<string, string>): string */
    private $transport;

    /**
     * @param (callable(string, array<string, scalar>, array<string, string>): string)|null $transport
     */
    public function __construct(
        private readonly string $baseUrl,
        #[\SensitiveParameter]
        private readonly string $apiKey,
        ?callable $transport = null
    ) {
        $this->transport = $transport ?? static fn (string $url, array $query, array $headers): string
            => Http::get($url, $query, $headers, PortainerContext::class);
    }

    /**
     * Environnements Portainer.
     *
     * @return list<array<string, mixed>>
     */
    public function endpoints(): array
    {
        return $this->getList('/api/endpoints');
    }

    /**
     * Stacks de tous les environnements.
     *
     * @return list<array<string, mixed>>
     */
    public function stacks(): array
    {
        return $this->getList('/api/stacks');
    }

    /**
     * Services Swarm. Podman, qui n'a pas de Swarm, répond « 404 Not Found » à /services (relevé sur Podman 6.2.1
     * derrière Portainer 2.45.4) et non « 503 » comme Docker : il est lu comme un hôte autonome.
     */
    public function services(int $endpointId): array
    {
        try {
            return $this->readServices($endpointId);
        } catch (EngineException $e) {
            if ($e->getMessage() === EngineException::NOT_FOUND && $this->isPodman($endpointId)) {
                throw new PortainerException(PortainerException::NOT_SWARM);
            }
            throw $e;
        }
    }

    /**
     * Fichier Compose d'une stack (#87, voir Drift\StackDrift). Il peut contenir des secrets : il reste en
     * mémoire le temps de l'import, seuls l'image, l'étiquette et les réplicas en sont gardés.
     */
    public function stackFile(int $stackId): string
    {
        $content = $this->getObject(sprintf('/api/stacks/%d/file', $stackId))['StackFileContent'] ?? null;
        if (!is_string($content)) {
            throw new PortainerException(PortainerException::UNEXPECTED);
        }

        return $content;
    }

    /**
     * Réglages publics (#81) : méthode d'authentification (AuthenticationMethod : 1 interne, 2 LDAP,
     * 3 OAuth). Route « public » de Portainer, sans donnée sensible.
     *
     * @return array<string, mixed>
     */
    public function publicSettings(): array
    {
        return $this->getObject('/api/settings/public');
    }

    /**
     * Utilisateur du jeton (#81) : Id, Username, Role, pour savoir si la revue est complète.
     *
     * @return array<string, mixed>
     */
    public function me(): array
    {
        return $this->getObject('/api/users/me');
    }

    /**
     * Utilisateurs (#81) : Id, Username, Role ; sans mot de passe. Refusé (403) à un utilisateur
     * standard, filtré pour un chef d'équipe.
     *
     * @return list<array<string, mixed>>
     */
    public function users(): array
    {
        return $this->getList('/api/users');
    }

    /**
     * Équipes (#81) : Id, Name.
     *
     * @return list<array<string, mixed>>
     */
    public function teams(): array
    {
        return $this->getList('/api/teams');
    }

    /**
     * Appartenances aux équipes (#81) : UserID, TeamID, Role (1 chef d'équipe, 2 membre).
     *
     * @return list<array<string, mixed>>
     */
    public function teamMemberships(): array
    {
        return $this->getList('/api/team_memberships');
    }

    /**
     * Groupes d'environnements (#81) : Id, Name, UserAccessPolicies, TeamAccessPolicies.
     *
     * @return list<array<string, mixed>>
     */
    public function endpointGroups(): array
    {
        return $this->getList('/api/endpoint_groups');
    }

    /**
     * Jetons d'API d'un utilisateur (#81) : description, préfixe, dateCreated, lastUsed. Portainer
     * ne renvoie jamais la valeur du jeton (empreinte vidée) ; refusé (403) pour un autre
     * administrateur.
     *
     * @return list<array<string, mixed>>
     */
    public function userTokens(int $userId): array
    {
        return $this->getList(sprintf('/api/users/%d/tokens', $userId));
    }

    /**
     * @param array<string, scalar> $query
     * @return array<mixed>
     * @throws PortainerException
     */
    private function get(string $path, array $query): array
    {
        try {
            $body = ($this->transport)($this->baseUrl . $path, $query, [
                'Accept'    => 'application/json',
                'X-API-Key' => $this->apiKey,
            ]);
        } catch (\Throwable $e) {
            throw PortainerException::fromThrowable($e);
        }
        $data = json_decode($body, true);
        if (!is_array($data)) {
            throw new PortainerException(PortainerException::UNEXPECTED);
        }

        return $data;
    }

    private function enginePath(int $endpointId): string
    {
        return sprintf('/api/endpoints/%d/docker', $endpointId);
    }

    private function unexpected(): PortainerException
    {
        return new PortainerException(PortainerException::UNEXPECTED);
    }

    /**
     * L'import continue sans /version ; l'erreur est relevée pour un hôte déjà reconnu comme Podman (Importer).
     */
    private function versionUnreadable(int $endpointId, EngineException $e): void
    {
        $this->versionFailures[$endpointId] = $e;
    }
}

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

/**
 * Lecture seule de l'API Portainer : uniquement des requêtes GET, authentifiées par l'en-tête
 * X-API-Key (jeton d'accès d'un utilisateur Portainer dédié, aux droits minimaux).
 *
 * Le transport est injectable (tests sans réseau) ; par défaut Compat\Http::get(), qui passe par
 * le client HTTP de GLPI (proxy, réseaux privés refusés en GLPI 12 sauf contexte autorisé) et ne
 * suit aucune redirection.
 */
final class PortainerClient
{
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
     * @return list<array<string, mixed>>
     */
    public function services(int $endpointId): array
    {
        return $this->getList(sprintf('/api/endpoints/%d/docker/services', $endpointId));
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function nodes(int $endpointId): array
    {
        return $this->getList(sprintf('/api/endpoints/%d/docker/nodes', $endpointId));
    }

    /**
     * Tâches dont l'état voulu est « running » (réplicas en cours et leur nœud).
     *
     * @return list<array<string, mixed>>
     */
    public function tasks(int $endpointId): array
    {
        return $this->getList(
            sprintf('/api/endpoints/%d/docker/tasks', $endpointId),
            ['filters' => (string) json_encode(['desired-state' => ['running']])]
        );
    }

    /**
     * Réseaux, pour afficher leur nom plutôt que leur identifiant.
     *
     * @return list<array<string, mixed>>
     */
    public function networks(int $endpointId): array
    {
        return $this->getList(sprintf('/api/endpoints/%d/docker/networks', $endpointId));
    }

    /**
     * Informations du moteur Docker d'un environnement autonome : nom d'hôte, version, identifiant.
     *
     * @return array<string, mixed>
     */
    public function info(int $endpointId): array
    {
        return $this->getObject(sprintf('/api/endpoints/%d/docker/info', $endpointId));
    }

    /**
     * Conteneurs d'un hôte Docker autonome, arrêtés compris. La liste de l'API Docker ne contient
     * pas les variables d'environnement.
     *
     * @return list<array<string, mixed>>
     */
    public function containers(int $endpointId): array
    {
        return $this->getList(sprintf('/api/endpoints/%d/docker/containers/json', $endpointId), ['all' => 1]);
    }

    /**
     * Images de l'hôte : empreintes du dépôt (RepoDigests) des images des conteneurs.
     *
     * @return list<array<string, mixed>>
     */
    public function images(int $endpointId): array
    {
        return $this->getList(sprintf('/api/endpoints/%d/docker/images/json', $endpointId));
    }

    /**
     * Détail d'un conteneur : politique de redémarrage (absente de la liste) et réglages de sécurité
     * (#71). La réponse de Docker contient aussi les variables d'environnement : elle reste en
     * mémoire le temps de l'import, n'est ni enregistrée ni journalisée, et les variables ne sont
     * examinées que si la connexion le demande (#200, EnvironmentSecrets).
     *
     * @return array<string, mixed>
     */
    public function container(int $endpointId, string $containerId): array
    {
        return $this->getObject(sprintf(
            '/api/endpoints/%d/docker/containers/%s/json',
            $endpointId,
            rawurlencode($containerId)
        ));
    }

    /**
     * Consommation d'un conteneur (#93) : un seul relevé, sans attendre le suivant (« one-shot »).
     * https://docs.docker.com/reference/api/engine/version/v1.47/#tag/Container/operation/ContainerStats
     *
     * @return array<string, mixed>
     */
    public function containerStats(int $endpointId, string $containerId): array
    {
        return $this->getObject(
            sprintf('/api/endpoints/%d/docker/containers/%s/stats', $endpointId, rawurlencode($containerId)),
            ['stream' => 'false', 'one-shot' => 'true']
        );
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
     * @return list<array<string, mixed>>
     * @throws PortainerException
     */
    private function getList(string $path, array $query = []): array
    {
        $data = $this->get($path, $query);
        if (!array_is_list($data)) {
            throw new PortainerException(PortainerException::UNEXPECTED);
        }

        return array_values(array_filter($data, 'is_array'));
    }

    /**
     * @param array<string, scalar> $query
     * @return array<string, mixed>
     * @throws PortainerException
     */
    private function getObject(string $path, array $query = []): array
    {
        $data = $this->get($path, $query);
        if ($data !== [] && array_is_list($data)) {
            throw new PortainerException(PortainerException::UNEXPECTED);
        }

        /** @var array<string, mixed> $data */
        return $data;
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
}

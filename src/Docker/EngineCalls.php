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
 * Lectures de l'API Docker Engine (https://docs.docker.com/reference/api/engine/), les mêmes que l'API
 * soit relayée par Portainer (PortainerClient) ou jointe directement (EngineClient, #79). La classe qui
 * l'utilise donne le préfixe des chemins et la requête GET.
 *
 * Podman y est reconnu au composant « Podman Engine » de /version
 * (https://docs.docker.com/reference/api/engine/version/v1.47/#tag/System/operation/SystemVersion) : sa version est
 * alors précédée de son nom, et l'identifiant de /info, qui change à chaque appel, est ignoré.
 */
trait EngineCalls
{
    /** @var array<int, array{product: string, version: string, api: string}> */
    private array $versions = [];

    /** @var array<int, EngineException> Environnements dont /version n'a pas pu être lu. */
    private array $versionFailures = [];

    /**
     * Préfixe des chemins de l'API Docker de cet environnement, sans barre à la fin.
     */
    abstract private function enginePath(int $endpointId): string;

    /**
     * @param array<string, scalar> $query
     * @return array<mixed>
     * @throws EngineException
     */
    abstract private function get(string $path, array $query): array;

    /**
     * Erreur d'une réponse qui n'est pas celle de l'API attendue.
     */
    abstract private function unexpected(): EngineException;

    /**
     * /version illisible : relève l'erreur, ou la lève si la lecture ne doit pas continuer.
     *
     * @throws EngineException
     */
    abstract private function versionUnreadable(int $endpointId, EngineException $e): void;

    /**
     * @return list<array<string, mixed>>
     */
    public function services(int $endpointId): array
    {
        return $this->getList($this->enginePath($endpointId) . '/services');
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function nodes(int $endpointId): array
    {
        return $this->getList($this->enginePath($endpointId) . '/nodes');
    }

    /**
     * Tâches dont l'état voulu est « running » (réplicas en cours et leur nœud).
     *
     * @return list<array<string, mixed>>
     */
    public function tasks(int $endpointId): array
    {
        return $this->getList(
            $this->enginePath($endpointId) . '/tasks',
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
        return $this->getList($this->enginePath($endpointId) . '/networks');
    }

    /**
     * Informations du moteur d'un environnement autonome : nom d'hôte, version, identifiant (aucun pour Podman).
     *
     * @return array<string, mixed>
     */
    public function info(int $endpointId): array
    {
        $info = $this->getObject($this->enginePath($endpointId) . '/info');
        if (isset($info['ServerVersion']) && is_scalar($info['ServerVersion']) && $this->isPodman($endpointId)) {
            unset($info['ID']);
            $info['ServerVersion'] = EngineClient::PODMAN . ' ' . $info['ServerVersion'];
        }

        return $info;
    }

    /**
     * Nom et version du moteur, version de son API ; lus une fois par environnement.
     *
     * @return array{product: string, version: string, api: string}
     * @throws EngineException
     */
    public function version(int $endpointId = EngineClient::ENDPOINT_ID): array
    {
        if (!isset($this->versions[$endpointId])) {
            $data = $this->getObject($this->enginePath($endpointId) . '/version');
            $components = is_array($data['Components'] ?? null) ? $data['Components'] : [];
            $this->versions[$endpointId] = [
                'product' => in_array(EngineClient::PODMAN_COMPONENT, array_column($components, 'Name'), true)
                    ? EngineClient::PODMAN
                    : 'Docker',
                'version' => is_scalar($data['Version'] ?? null) ? (string) $data['Version'] : '',
                'api'     => is_scalar($data['ApiVersion'] ?? null) ? (string) $data['ApiVersion'] : '',
            ];
        }

        return $this->versions[$endpointId];
    }

    /**
     * Erreur qui a empêché de lire /version : le moteur est alors inconnu, et tenu pour un Docker.
     */
    public function versionFailure(int $endpointId): ?EngineException
    {
        return $this->versionFailures[$endpointId] ?? null;
    }

    private function isPodman(int $endpointId): bool
    {
        try {
            return $this->version($endpointId)['product'] === EngineClient::PODMAN;
        } catch (EngineException $e) {
            $this->versionUnreadable($endpointId, $e);

            return false;
        }
    }

    /**
     * Conteneurs d'un hôte Docker autonome, arrêtés compris. La liste de l'API Docker ne contient
     * pas les variables d'environnement. Le conteneur technique d'un pod de Podman, sans image, n'est pas
     * un service : il est écarté.
     *
     * @return list<array<string, mixed>>
     */
    public function containers(int $endpointId): array
    {
        $containers = $this->getList($this->enginePath($endpointId) . '/containers/json', ['all' => 1]);

        return array_values(array_filter($containers, static fn (array $container): bool
            => ($container['Image'] ?? null) !== ''
                || !in_array($container['ImageID'] ?? '', ['', 'sha256:'], true)));
    }

    /**
     * Images de l'hôte : empreintes du dépôt (RepoDigests) des images des conteneurs.
     *
     * @return list<array<string, mixed>>
     */
    public function images(int $endpointId): array
    {
        return $this->getList($this->enginePath($endpointId) . '/images/json');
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
            '%s/containers/%s/json',
            $this->enginePath($endpointId),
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
            sprintf('%s/containers/%s/stats', $this->enginePath($endpointId), rawurlencode($containerId)),
            ['stream' => 'false', 'one-shot' => 'true']
        );
    }

    /**
     * @param array<string, scalar> $query
     * @return list<array<string, mixed>>
     * @throws EngineException
     */
    private function getList(string $path, array $query = []): array
    {
        $data = $this->get($path, $query);
        if (!array_is_list($data)) {
            throw $this->unexpected();
        }

        return array_values(array_filter($data, 'is_array'));
    }

    /**
     * @param array<string, scalar> $query
     * @return array<string, mixed>
     * @throws EngineException
     */
    private function getObject(string $path, array $query = []): array
    {
        $data = $this->get($path, $query);
        if ($data !== [] && array_is_list($data)) {
            throw $this->unexpected();
        }

        /** @var array<string, mixed> $data */
        return $data;
    }
}

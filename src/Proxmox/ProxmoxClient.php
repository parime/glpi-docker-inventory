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

namespace GlpiPlugin\Dockerinventory\Proxmox;

use GlpiPlugin\Dockerinventory\Compat\Http;

/**
 * Lecture seule de l'API REST de Proxmox VE (#82) : uniquement des GET, sous l'adresse enregistrée sur
 * la connexion, avec un jeton d'API.
 *
 * Documentation officielle (Proxmox VE 9) :
 * - chemins, paramètres, réponses et droits : https://pve.proxmox.com/pve-docs/api-viewer/
 *   (schéma : https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js) ;
 * - réponses JSON sous la clé « data » : https://pve.proxmox.com/wiki/Proxmox_VE_API ;
 * - jeton (« PVEAPIToken=USER@REALM!TOKENID=UUID ») et rôle PVEAuditor :
 *   https://pve.proxmox.com/pve-docs/chapter-pveum.html.
 *
 * Droits demandés par la documentation : aucun pour /version et /nodes ; VM.Audit sur /vms/{vmid}
 * pour les conteneurs ; Datastore.Audit sur /storage/{storage} pour les modèles. Le rôle PVEAuditor
 * (lecture seule) les donne.
 */
final class ProxmoxClient
{
    /** « utilisateur@domaine!jeton », format documenté de l'identifiant complet d'un jeton. */
    public const TOKEN_ID = '/^[^\s:\/!]+@[A-Za-z][A-Za-z0-9.\-_]+![A-Za-z][A-Za-z0-9.\-_]+$/';

    public const EXAMPLE_TOKEN_ID = 'glpi@pve!inventaire';

    /** @var callable(string, array<string, scalar>, array<string, string>): string */
    private $transport;

    private int $requests = 0;

    /**
     * @param string|null $caFile Certificat d'autorité du cluster (null : autorités du système).
     * @param (callable(string, array<string, scalar>, array<string, string>): string)|null $transport
     */
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $tokenId,
        #[\SensitiveParameter]
        private readonly string $secret,
        ?string $caFile = null,
        ?callable $transport = null
    ) {
        $this->transport = $transport ?? static fn (string $url, array $query, array $headers): string
            => Http::get($url, $query, $headers, ProxmoxContext::class, 20, $caFile);
    }

    public function requests(): int
    {
        return $this->requests;
    }

    /**
     * Version de Proxmox VE (GET /version), vide si elle n'est pas donnée.
     */
    public function version(): string
    {
        $version = $this->get('/version')['version'] ?? '';

        return is_scalar($version) ? mb_substr(trim((string) $version), 0, 64) : '';
    }

    /**
     * Nœuds du cluster (GET /nodes) : `node` et `status` (online, offline, unknown).
     *
     * @return list<array<string, mixed>>
     */
    public function nodes(): array
    {
        return $this->rows('/nodes');
    }

    /**
     * Conteneurs LXC d'un nœud (GET /nodes/{node}/lxc) : seulement ceux que le jeton peut auditer.
     *
     * @return list<array<string, mixed>>
     */
    public function containers(string $node): array
    {
        return $this->rows(self::node($node) . '/lxc');
    }

    /**
     * Configuration en vigueur d'un conteneur (GET /nodes/{node}/lxc/{vmid}/config).
     *
     * @return array<mixed>
     */
    public function config(string $node, int $vmid): array
    {
        return $this->get(self::node($node) . '/lxc/' . $vmid . '/config', ['current' => 1]);
    }

    /**
     * Adresses des interfaces d'un conteneur démarré (GET /nodes/{node}/lxc/{vmid}/interfaces).
     *
     * @return list<array<string, mixed>>
     */
    public function interfaces(string $node, int $vmid): array
    {
        return $this->rows(self::node($node) . '/lxc/' . $vmid . '/interfaces');
    }

    /**
     * État d'un conteneur (GET /nodes/{node}/lxc/{vmid}/status/current).
     *
     * @return array<mixed>
     */
    public function status(string $node, int $vmid): array
    {
        return $this->get(self::node($node) . '/lxc/' . $vmid . '/status/current');
    }

    /**
     * Stockages d'un nœud qui contiennent des modèles (GET /nodes/{node}/storage).
     *
     * @return list<array<string, mixed>>
     */
    public function templateStorages(string $node): array
    {
        return $this->rows(self::node($node) . '/storage', ['content' => 'vztmpl', 'enabled' => 1]);
    }

    /**
     * Modèles d'un stockage (GET /nodes/{node}/storage/{storage}/content).
     *
     * @return list<array<string, mixed>>
     */
    public function templates(string $node, string $storage): array
    {
        return $this->rows(
            self::node($node) . '/storage/' . rawurlencode($storage) . '/content',
            ['content' => 'vztmpl']
        );
    }

    private static function node(string $node): string
    {
        return '/nodes/' . rawurlencode($node);
    }

    /**
     * @param array<string, scalar> $query
     * @return list<array<string, mixed>>
     */
    private function rows(string $path, array $query = []): array
    {
        $data = $this->get($path, $query);
        if (!array_is_list($data)) {
            throw new ProxmoxException(ProxmoxException::UNEXPECTED);
        }

        return array_values(array_filter($data, 'is_array'));
    }

    /**
     * @param array<string, scalar> $query
     * @return array<mixed> Contenu de « data ».
     * @throws ProxmoxException
     */
    private function get(string $path, array $query = []): array
    {
        $this->requests++;
        try {
            $body = ($this->transport)(rtrim($this->baseUrl, '/') . '/api2/json' . $path, $query, [
                'Accept'        => 'application/json',
                'Authorization' => 'PVEAPIToken=' . $this->tokenId . '=' . $this->secret,
            ]);
        } catch (\Throwable $e) {
            throw ProxmoxException::fromThrowable($e);
        }
        $answer = json_decode($body, true);
        if (!is_array($answer) || !is_array($answer['data'] ?? null)) {
            throw new ProxmoxException(ProxmoxException::UNEXPECTED);
        }

        return $answer['data'];
    }
}

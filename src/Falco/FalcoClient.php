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

use GlpiPlugin\Dockerinventory\Compat\Http;

/**
 * Lecture seule des alertes de Falco gardées par Falcosidekick-UI (#202) : uniquement des GET sur
 * /api/v1/version et /api/v1/events/search, sous l'adresse enregistrée sur la connexion. Aucun point
 * d'entrée n'est ouvert dans GLPI, aucune autre adresse n'est appelée.
 *
 * Interface décrite par le projet (v2.3) :
 * https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/README.md
 * https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/docs/swagger.yaml
 * https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/internal/models/models.go
 *
 * Authentification basique si un utilisateur est donné, sinon aucune (FALCOSIDEKICK_UI_DISABLEAUTH).
 * Transport injectable (tests sans réseau) ; par défaut Compat\Http::get(), réponse bornée.
 */
final class FalcoClient
{
    /** Alertes demandées par page (paramètre limit). */
    public const PER_PAGE = 500;

    /** Taille maximale d'une page. */
    private const MAX_BYTES = 16 * 1024 * 1024;

    /** @var callable(string, array<string, scalar>, array<string, string>): string */
    private $transport;

    /**
     * @param (callable(string, array<string, scalar>, array<string, string>): string)|null $transport
     */
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $username = '',
        #[\SensitiveParameter]
        private readonly string $secret = '',
        ?callable $transport = null
    ) {
        $this->transport = $transport ?? static fn (string $url, array $query, array $headers): string
            => Http::get($url, $query, $headers, FalcoContext::class, 30, null, self::MAX_BYTES);
    }

    /**
     * Version de Falcosidekick-UI (champ gitVersion), chaîne vide si elle n'est pas donnée.
     */
    public function version(): string
    {
        $version = $this->get('/api/v1/version', [])['gitVersion'] ?? '';

        return is_scalar($version) ? mb_substr(trim((string) $version), 0, 32) : '';
    }

    /**
     * Une page d'alertes, de la plus récente à la plus ancienne.
     *
     * @param int $since Alertes des dernières secondes seulement.
     * @param list<string> $priorities Noms de priorité de Falco.
     * @param int $page À partir de 1.
     * @return array{events: list<array<mixed>>, total: int} `total` : alertes qui répondent à la recherche.
     * @throws FalcoException
     */
    public function events(int $since, array $priorities, int $page = 1, int $limit = self::PER_PAGE): array
    {
        $data = $this->get('/api/v1/events/search', [
            'since'    => $since . 's',
            'priority' => implode(',', $priorities),
            'limit'    => $limit,
            'page'     => $page,
        ]);
        $statistics = $data['statistics'] ?? null;
        $total = is_array($statistics) ? ($statistics['all'] ?? null) : null;
        // « results » peut manquer quand il n'y a rien ; « statistics.all » est toujours là.
        $events = $data['results'] ?? [];
        if (!is_int($total) || !is_array($events)) {
            throw new FalcoException(FalcoException::UNEXPECTED);
        }

        // Liste d'après le code, table indexée d'après swagger.yaml : les deux sont acceptées.
        return ['events' => array_values(array_filter($events, is_array(...))), 'total' => $total];
    }

    /**
     * @param array<string, scalar> $query
     * @return array<mixed>
     * @throws FalcoException
     */
    private function get(string $path, array $query): array
    {
        $headers = ['Accept' => 'application/json'];
        if ($this->username !== '') {
            $headers['Authorization'] = 'Basic ' . base64_encode($this->username . ':' . $this->secret);
        }
        try {
            $body = ($this->transport)(rtrim($this->baseUrl, '/') . $path, $query, $headers);
        } catch (\Throwable $e) {
            throw FalcoException::fromThrowable($e);
        }
        $data = json_decode($body, true, 32, JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_array($data)) {
            throw new FalcoException(FalcoException::UNEXPECTED);
        }

        return $data;
    }
}

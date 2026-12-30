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

namespace GlpiPlugin\Dockerinventory\Helm;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Portainer\UrlPolicy;

/**
 * Dépôts de charts Helm indiqués par l'administrateur sur la connexion Kubernetes (#88), facultatifs :
 * un seul GET <dépôt>/index.yaml par dépôt (https://helm.sh/docs/topics/chart_repository/), sans
 * identifiants ; ni nom de release, ni nom de chart, ni version déployée n'est envoyé.
 *
 * HTTPS obligatoire, certificat vérifié par les autorités du système, aucune redirection, réseaux
 * privés refusés en GLPI 12 sauf contexte HelmContext, liste GLPI_SERVERSIDE_URL_ALLOWLIST en
 * GLPI 11, taille et durée bornées. Un registre OCI n'a pas d'index : il n'est pas lu.
 */
final class ChartRepository
{
    public const MAX_BYTES = 20 * 1024 * 1024;

    public const TIMEOUT = 30;

    /** Dépôts par connexion. */
    public const MAX_REPOSITORIES = 10;

    /** @var callable(string): string */
    private $transport;

    /**
     * @param (callable(string): string)|null $transport Tests sans réseau.
     */
    public function __construct(?callable $transport = null)
    {
        $this->transport = $transport ?? static fn (string $url): string => Http::get(
            $url,
            [],
            ['Accept' => 'application/yaml, text/yaml, */*'],
            HelmContext::class,
            self::TIMEOUT,
            null,
            self::MAX_BYTES
        );
    }

    /**
     * Adresses du réglage : une par ligne (ou séparées par des espaces), sans « /index.yaml ».
     *
     * @return list<string>
     */
    public static function urls(string $text): array
    {
        $urls = preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $urls = array_map(
            static fn (string $url): string => (string) preg_replace('#/index\.yaml$#', '', UrlPolicy::normalize($url)),
            $urls
        );

        return array_values(array_unique($urls));
    }

    /**
     * Première adresse refusée, null si toutes sont acceptées.
     *
     * @param list<string> $urls
     */
    public static function invalid(array $urls): ?string
    {
        foreach ($urls as $url) {
            if (strlen($url) > 255 || UrlPolicy::check($url, false) !== null) {
                return $url;
            }
        }

        return null;
    }

    /**
     * Contenu d'index.yaml.
     *
     * @throws HelmException
     */
    public function index(string $url): string
    {
        try {
            $body = ($this->transport)($url . '/index.yaml');
        } catch (\Throwable $e) {
            throw HelmException::fromThrowable($e);
        }
        if (strlen($body) > self::MAX_BYTES) {
            throw new HelmException(HelmException::TOO_LARGE);
        }

        return $body;
    }
}

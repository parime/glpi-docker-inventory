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

/**
 * Adresse d'une source saisie en trois champs (issue #143) : hôte (nom ou adresse IP), port et
 * chemin de base facultatifs. Le formulaire n'envoie ainsi aucune URL complète, qu'un pare-feu
 * applicatif (FortiGate, signature 20000008) prend pour une inclusion de fichier distant. Le schéma
 * est ajouté par le serveur : https, ou http seulement quand la connexion l'a choisi.
 *
 * L'adresse complète reste enregistrée (colonne `url`), calculée ici : les clients des sources
 * l'utilisent telle quelle, et UrlPolicy la contrôle encore.
 */
final class ServerAddress
{
    public const ERROR_HOST = 'host';
    public const ERROR_PORT = 'port';
    public const ERROR_PATH = 'path';

    private const PATH_MAX = 200;

    /**
     * Adresse calculée à partir des champs saisis.
     *
     * @return array{url: string, host: string, port: int, base_path: string}|self::ERROR_*
     */
    public static function compose(string $host, string $port, string $path, bool $http): array|string
    {
        $host = trim($host);
        // Toléré : « https:// » collé devant le nom (copie depuis un navigateur), et un nom suivi
        // d'un chemin quand le champ du chemin est vide.
        $host = (string) preg_replace('#^https?://#i', '', $host);
        $host = rtrim($host, '/');
        $slash = strpos($host, '/');
        if ($slash !== false) {
            if (trim($path) !== '') {
                return self::ERROR_HOST;
            }
            $path = substr($host, $slash);
            $host = substr($host, 0, $slash);
        }
        $port = trim($port);
        // « hôte:4430 » (ou « [::1]:4430 ») accepté seulement si le port n'est pas saisi à part.
        if (preg_match('/^(\[[^\]]+\]|[^:\[\]]+):([0-9]+)$/', $host, $match) === 1) {
            if ($port !== '') {
                return self::ERROR_PORT;
            }
            $host = $match[1];
            $port = $match[2];
        }
        $host = self::normalizeHost($host);
        if ($host === null) {
            return self::ERROR_HOST;
        }
        $portNumber = self::normalizePort($port);
        if ($portNumber === null) {
            return self::ERROR_PORT;
        }
        $basePath = self::normalizePath($path);
        if ($basePath === null) {
            return self::ERROR_PATH;
        }

        return [
            'url'       => self::build($host, $portNumber, $basePath, $http),
            'host'      => $host,
            'port'      => $portNumber,
            'base_path' => $basePath,
        ];
    }

    /**
     * Champs d'une adresse complète déjà enregistrée (migration, appels directs par l'API).
     *
     * @return array{host: string, port: int, base_path: string, http: bool}|null Null si l'adresse
     *     n'est pas une adresse http(s) exploitable.
     */
    public static function split(string $url): ?array
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            return null;
        }
        $host = self::normalizeHost((string) $parts['host']);
        $basePath = self::normalizePath((string) ($parts['path'] ?? ''));
        if ($host === null || $basePath === null) {
            return null;
        }

        return [
            'host'      => $host,
            'port'      => (int) ($parts['port'] ?? 0),
            'base_path' => $basePath,
            'http'      => $scheme === 'http',
        ];
    }

    /**
     * Adresse complète : schéma, hôte (IPv6 entre crochets), port s'il est donné, chemin de base.
     */
    public static function build(string $host, int $port, string $basePath, bool $http): string
    {
        if ($host === '') {
            return '';
        }

        return ($http ? 'http' : 'https') . '://'
            . (str_contains($host, ':') ? '[' . $host . ']' : $host)
            . ($port > 0 ? ':' . $port : '')
            . $basePath;
    }

    /**
     * Nom d'hôte (lettres, chiffres, tirets, soulignés, points), adresse IPv4 ou IPv6. Rendu en
     * minuscules, sans point final ni crochets ; null s'il ne convient pas.
     */
    public static function normalizeHost(string $host): ?string
    {
        $host = strtolower(trim($host));
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);

            return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? $host : null;
        }
        if (str_contains($host, ':')) {
            return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? $host : null;
        }
        $host = rtrim($host, '.');
        if ($host === '' || strlen($host) > 253) {
            return null;
        }
        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if (preg_match('/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/', $label) !== 1) {
                return null;
            }
        }
        // Que des chiffres : une adresse IPv4, qui doit alors être valide (pas de 999.1.1.1).
        $numeric = preg_match('/^[0-9.]+$/', $host) === 1;
        if ($numeric && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return null;
        }

        return $host;
    }

    /**
     * Port saisi : vide (port par défaut du schéma, 0) ou 1 à 65535 ; null sinon.
     */
    public static function normalizePort(string $port): ?int
    {
        $port = trim($port);
        if ($port === '' || $port === '0') {
            return 0;
        }
        if (preg_match('/^[0-9]{1,5}$/', $port) !== 1 || (int) $port < 1 || (int) $port > 65535) {
            return null;
        }

        return (int) $port;
    }

    /**
     * Chemin de base (« /portainer », « /k8s/clusters/c-abc ») : segments de caractères sûrs, sans
     * « . » ni « .. », sans requête ni fragment. Rendu avec une barre au début et sans barre à la
     * fin ; chaîne vide s'il n'y en a pas, null s'il ne convient pas.
     */
    public static function normalizePath(string $path): ?string
    {
        $path = trim(trim($path), '/');
        if ($path === '') {
            return '';
        }
        if (strlen($path) > self::PATH_MAX) {
            return null;
        }
        foreach (explode('/', $path) as $segment) {
            if (
                preg_match('/^(?:[A-Za-z0-9._~+@-]|%[0-9A-Fa-f]{2})+$/', $segment) !== 1
                || $segment === '.'
                || $segment === '..'
            ) {
                return null;
            }
        }

        return '/' . $path;
    }
}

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
 * Adresse d'un serveur Portainer : HTTPS obligatoire sauf autorisation explicite de HTTP (la clé
 * d'API circulerait en clair), sans identifiants, requête ni fragment.
 */
final class UrlPolicy
{
    public const ERROR_INVALID = 'invalid';
    public const ERROR_HTTPS_REQUIRED = 'https_required';
    public const ERROR_CREDENTIALS = 'credentials';

    public static function normalize(string $url): string
    {
        return rtrim(trim($url), '/');
    }

    /**
     * @return self::ERROR_*|null Null si l'adresse est acceptée.
     */
    public static function check(string $url, bool $allowHttp): ?string
    {
        $parts = parse_url($url);
        if (
            $parts === false
            || !isset($parts['scheme'], $parts['host'])
            || $parts['host'] === ''
            || isset($parts['query'])
            || isset($parts['fragment'])
            || preg_match('/\s/', $url) === 1
        ) {
            return self::ERROR_INVALID;
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return self::ERROR_CREDENTIALS;
        }
        $scheme = strtolower($parts['scheme']);
        if ($scheme === 'https') {
            return null;
        }
        if ($scheme === 'http') {
            return $allowHttp ? null : self::ERROR_HTTPS_REQUIRED;
        }

        return self::ERROR_INVALID;
    }

    /**
     * Adresse rebâtie à partir du protocole, du nom (ou de l'adresse IP, suivi au besoin d'un chemin) et
     * du port saisis séparément (issue #143) : le formulaire n'envoie pas d'URL complète, qu'un pare-feu
     * applicatif peut prendre pour une inclusion de fichier distant et bloquer. Un protocole collé au
     * début du nom est toléré. Null si les parties ne conviennent pas ; l'adresse obtenue passe ensuite
     * par check(), qui décide seule de HTTP et des identifiants.
     */
    public static function fromParts(string $scheme, string $address, string $port): ?string
    {
        $scheme = strtolower(trim($scheme));
        $address = trim($address);
        if (preg_match('#^(https?)://#i', $address, $match) === 1) {
            $scheme = strtolower($match[1]);
            $address = substr($address, strlen($match[0]));
        }
        $port = trim($port);
        if (
            !in_array($scheme, ['https', 'http'], true)
            || $address === ''
            || str_contains($address, '://')
            || ($port !== '' && (preg_match('/^[1-9][0-9]{0,4}$/', $port) !== 1 || (int) $port > 65535))
        ) {
            return null;
        }
        $slash = strpos($address, '/');
        $host = $slash === false ? $address : substr($address, 0, $slash);
        $path = $slash === false ? '' : substr($address, $slash);
        if ($host === '') {
            return null;
        }
        // Une adresse IPv6 sans crochets (deux « : » ou plus) est mise entre crochets.
        if (substr_count($host, ':') > 1 && !str_starts_with($host, '[')) {
            $host = '[' . $host . ']';
        }
        if ($port !== '') {
            // Un port écrit dans le nom (« hôte:9443 ») n'est accepté que sans port séparé.
            if (preg_match('/:[0-9]+$/', $host) === 1) {
                return null;
            }
            $host .= ':' . $port;
        }

        return self::normalize($scheme . '://' . $host . $path);
    }

    /**
     * Protocole, nom (suivi du chemin) et port d'une adresse enregistrée, pour préremplir le formulaire.
     *
     * @return array{scheme: string, address: string, port: string}
     */
    public static function parts(string $url): array
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['host']) || $parts['host'] === '') {
            return ['scheme' => 'https', 'address' => '', 'port' => ''];
        }

        return [
            'scheme'  => strtolower((string) ($parts['scheme'] ?? '')) === 'http' ? 'http' : 'https',
            'address' => $parts['host'] . rtrim((string) ($parts['path'] ?? ''), '/'),
            'port'    => isset($parts['port']) ? (string) $parts['port'] : '',
        ];
    }
}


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

namespace GlpiPlugin\Dockerinventory;

/**
 * Le secret enregistré d'une connexion (clé, jeton, mot de passe) reste lié à son serveur : il est
 * gardé tant que le protocole, l'hôte et le port sont les mêmes, quelle que soit leur écriture ; sinon
 * il doit être saisi de nouveau. Fonctions pures : aucune base, aucun réseau.
 */
final class SecretBinding
{
    /**
     * Vrai si les deux adresses désignent le même serveur. Une adresse illisible n'est reconnue que
     * si elle est inchangée.
     */
    public static function sameServer(string $saved, string $new): bool
    {
        $saved = trim($saved);
        $new = trim($new);
        if ($saved === '' || $new === '') {
            return false;
        }
        $origin = self::origin($saved);

        return $saved === $new || ($origin !== '' && $origin === self::origin($new));
    }

    /**
     * « protocole://hôte:port » en minuscules, port par défaut compris ; '' si l'adresse n'est pas
     * http(s), contient des identifiants ou un hôte illisible.
     */
    public static function origin(string $url): string
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || isset($parts['user']) || isset($parts['pass'])) {
            return '';
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = rtrim(strtolower((string) ($parts['host'] ?? '')), '.');
        if (
            !in_array($scheme, ['http', 'https'], true)
            || preg_match('/^(?:[a-z0-9._\-]+|\[[0-9a-f:.]+\])$/D', $host) !== 1
        ) {
            return '';
        }

        return $scheme . '://' . $host . ':' . (int) ($parts['port'] ?? ($scheme === 'http' ? 80 : 443));
    }
}

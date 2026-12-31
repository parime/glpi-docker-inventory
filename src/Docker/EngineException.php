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

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;

/**
 * Échec d'un appel à l'API Docker Engine, directe ou relayée par Portainer (PortainerException). Le
 * message est un code stable (constantes ci-dessous), jamais le texte de l'exception d'origine.
 */
class EngineException extends \RuntimeException
{
    use HttpFailureCodes;

    /** Mêmes codes que PortainerException : l'import les compare. */
    public const NOT_FOUND = 'not_found';
    public const NOT_SWARM = 'not_swarm';

    public const UNAUTHORIZED = 'engine_unauthorized';
    public const FORBIDDEN = 'engine_forbidden';
    public const PRIVATE_NETWORK = 'engine_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const CERTIFICATE = 'engine_certificate';
    public const UNEXPECTED = 'engine_unexpected';
    public const UNREACHABLE = 'engine_unreachable';

    /** Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()). */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        // Podman : consommation d'un conteneur sans cgroup, rien à mesurer.
        409 => self::NOT_FOUND,
        503 => self::NOT_SWARM,
    ];

    /**
     * Libellés des codes propres à la connexion directe.
     *
     * @return array<string, string>
     */
    public static function labels(): array
    {
        return [
            self::UNAUTHORIZED => __('Accès refusé par le proxy placé devant le moteur (401).', 'dockerinventory'),
            self::FORBIDDEN => __(
                'Lecture refusée (403) : le proxy placé devant le moteur doit autoriser ce chemin (voir le guide).',
                'dockerinventory'
            ),
            self::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            self::CERTIFICATE => __(
                'Échec TLS : vérifiez le certificat d’autorité, le nom du serveur et le certificat client.',
                'dockerinventory'
            ),
            self::UNEXPECTED => __(
                'Réponse inattendue : est-ce bien l’API de Docker ou de Podman ?',
                'dockerinventory'
            ),
            self::UNREACHABLE => __(
                'Moteur injoignable (réseau, port, délai, HTTP au lieu de HTTPS...).',
                'dockerinventory'
            ),
        ];
    }
}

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
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;
use GlpiPlugin\Dockerinventory\Docker\EngineException;

/**
 * Échec d'un appel à Portainer. Le message est un code stable (constantes ci-dessous), jamais le
 * texte de l'exception d'origine : il ne peut ainsi contenir ni la clé d'API ni une réponse
 * arbitraire du serveur.
 */
final class PortainerException extends EngineException
{
    use HttpFailureCodes;

    public const UNAUTHORIZED = 'unauthorized';
    public const FORBIDDEN = 'forbidden';
    public const NOT_FOUND = 'not_found';
    public const NOT_SWARM = 'not_swarm';
    public const PRIVATE_NETWORK = 'private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const UNEXPECTED = 'unexpected';
    public const UNREACHABLE = 'unreachable';

    /** Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()). */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        // Docker répond 503 « This node is not a swarm manager » hors Swarm.
        503 => self::NOT_SWARM,
    ];
}

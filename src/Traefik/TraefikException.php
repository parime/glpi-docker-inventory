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

namespace GlpiPlugin\Dockerinventory\Traefik;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;

/**
 * Échec d'une lecture de l'API de Traefik : le message est un code (libellé dans
 * Connection::errorLabels()), jamais le texte brut de la réponse ni le secret.
 */
final class TraefikException extends \RuntimeException
{
    use HttpFailureCodes;

    public const UNAUTHORIZED = 'traefik_unauthorized';
    public const FORBIDDEN = 'traefik_forbidden';
    public const NOT_FOUND = 'traefik_not_found';
    public const SERVER_ERROR = 'traefik_server_error';
    public const PRIVATE_NETWORK = 'traefik_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const UNEXPECTED = 'traefik_unexpected';
    public const UNREACHABLE = 'traefik_unreachable';

    /** Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()). */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        '5xx' => self::SERVER_ERROR,
    ];
}

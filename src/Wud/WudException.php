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

namespace GlpiPlugin\Dockerinventory\Wud;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;

/**
 * Échec d'un appel à WUD. Le message est un code stable (constantes ci-dessous), jamais le texte
 * de l'exception d'origine : il ne peut ainsi contenir ni le mot de passe ni une réponse
 * arbitraire du serveur.
 */
final class WudException extends \RuntimeException
{
    use HttpFailureCodes;

    public const UNAUTHORIZED = 'wud_unauthorized';
    public const FORBIDDEN = 'wud_forbidden';
    public const NOT_FOUND = 'wud_not_found';
    public const SERVER_ERROR = 'wud_server_error';
    public const PRIVATE_NETWORK = 'wud_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const UNEXPECTED = 'wud_unexpected';
    public const UNREACHABLE = 'wud_unreachable';

    /** Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()). */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        '5xx' => self::SERVER_ERROR,
    ];
}

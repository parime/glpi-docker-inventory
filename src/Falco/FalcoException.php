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
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;

/**
 * Échec d'une lecture de Falcosidekick-UI : le message est un code (libellé dans FalcoImporter), jamais
 * le texte brut de la réponse ni le mot de passe.
 */
final class FalcoException extends \RuntimeException
{
    use HttpFailureCodes;

    public const UNAUTHORIZED = 'falco_unauthorized';
    public const FORBIDDEN = 'falco_forbidden';
    public const NOT_FOUND = 'falco_not_found';
    public const SERVER_ERROR = 'falco_server_error';
    public const PRIVATE_NETWORK = 'falco_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const UNEXPECTED = 'falco_unexpected';
    public const UNREACHABLE = 'falco_unreachable';
    /** Une lecture de la même connexion est déjà en cours. */
    public const BUSY = 'falco_busy';

    /**
     * Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()).
     * 400 : réponse de Falcosidekick-UI quand sa base Redis refuse la recherche.
     */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        400 => self::SERVER_ERROR,
        '5xx' => self::SERVER_ERROR,
    ];
}

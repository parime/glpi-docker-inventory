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

namespace GlpiPlugin\Dockerinventory\Registry;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\HttpFailureCodes;

/**
 * Échec d'un appel à un registre (Docker Hub, Harbor, GitLab, GHCR). Le message est un code stable (constantes
 * ci-dessous), jamais le texte de l'exception d'origine : il ne peut contenir ni le mot de passe
 * du compte robot ni une réponse arbitraire du serveur.
 */
final class RegistryException extends \RuntimeException
{
    use HttpFailureCodes;

    public const UNAUTHORIZED = 'registry_unauthorized';
    public const FORBIDDEN = 'registry_forbidden';
    public const NOT_FOUND = 'registry_not_found';
    public const RATE_LIMITED = 'registry_rate_limited';
    public const SERVER_ERROR = 'registry_server_error';
    public const PRIVATE_NETWORK = 'registry_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const UNEXPECTED = 'registry_unexpected';
    public const UNREACHABLE = 'registry_unreachable';

    /** Pas une erreur d'appel : registre de l'image inconnu du plugin (ni Docker Hub, ni une connexion). */
    public const UNKNOWN_REGISTRY = 'registry_unknown';

    /** Pas une erreur d'appel : registre privé (401) sans identifiants sur la connexion. */
    public const NO_CREDENTIALS = 'registry_no_credentials';

    /** Le registre renvoie vers un autre serveur de jetons que celui de la connexion : compte non envoyé. */
    public const OTHER_AUTHORITY = 'registry_other_authority';

    /** Liste de tags trop longue pour en tirer une dernière version sûre. */
    public const TOO_MANY_TAGS = 'registry_too_many_tags';

    /** Pas une erreur d'appel : registre non interrogé (limite atteinte, ou Docker Hub injoignable). */
    public const SKIPPED = 'registry_skipped';

    /** Codes HTTP lus dans le message du client, dans l'ordre d'examen (voir Http::failureCode()). */
    private const BY_STATUS = [
        401 => self::UNAUTHORIZED,
        403 => self::FORBIDDEN,
        404 => self::NOT_FOUND,
        429 => self::RATE_LIMITED,
        '5xx' => self::SERVER_ERROR,
    ];
}

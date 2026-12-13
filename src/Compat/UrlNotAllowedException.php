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

namespace GlpiPlugin\Dockerinventory\Compat;

/**
 * Adresse refusée avant tout accès réseau : GLPI 11 ne l'autorise pas pour les appels sortants
 * (liste GLPI_SERVERSIDE_URL_ALLOWLIST, Toolbox::isUrlSafe()). Le message est le code stable
 * Http::URL_NOT_ALLOWED, sans l'adresse ni aucun nombre (les classes d'erreur des sources lisent
 * le code HTTP dans le message d'une exception).
 */
final class UrlNotAllowedException extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct(Http::URL_NOT_ALLOWED);
    }
}

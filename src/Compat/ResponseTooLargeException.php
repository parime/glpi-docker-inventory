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
 * Réponse plus grosse que la taille acceptée : téléchargement interrompu. Le message est stable (les
 * clients HTTP peuvent envelopper l'exception levée pendant le transfert, voir Http::isTooLarge()).
 */
final class ResponseTooLargeException extends \RuntimeException
{
    public const MESSAGE = 'response_too_large';

    public function __construct()
    {
        parent::__construct(self::MESSAGE);
    }
}

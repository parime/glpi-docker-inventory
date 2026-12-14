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
 * Construction d'une exception de source à partir de l'échec du client HTTP (voir
 * Http::failureCode()) : la classe qui l'utilise déclare PRIVATE_NETWORK, UNREACHABLE et BY_STATUS
 * (codes HTTP lus dans le message, dans l'ordre d'examen). Le message de l'exception est toujours
 * un code stable, jamais le texte d'origine.
 */
trait HttpFailureCodes
{
    public static function fromThrowable(\Throwable $e): self
    {
        return new self(Http::failureCode($e, self::PRIVATE_NETWORK, self::BY_STATUS, self::UNREACHABLE));
    }
}

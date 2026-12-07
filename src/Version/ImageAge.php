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

namespace GlpiPlugin\Dockerinventory\Version;

use DateTimeImmutable;
use DateTimeZone;

/**
 * Âge d'une image (#91) : jours écoulés depuis sa construction, d'après la date de création déjà
 * relevée par les imports, sans aucun appel de plus. Une image peut porter un tag à jour et n'avoir
 * pas été reconstruite depuis longtemps : les correctifs de son image de base n'y sont pas.
 *
 * Sources, de la plus sûre à la moins sûre (la première connue l'emporte) :
 * - SOURCE_WUD : `image.created` des conteneurs lus par What's Up Docker (image qui tourne) ;
 * - SOURCE_DOCKER : `Created` de GET /images/json de l'API Docker Engine, relayée par Portainer, pour
 *   les conteneurs des hôtes autonomes (image qui tourne) ;
 * - SOURCE_HARBOR : `extra_attrs.created` de l'artefact Harbor rattaché au service (empreinte, sinon tag).
 *
 * Aucune date : âge inconnu, jamais deviné (la date d'envoi dans le registre n'est pas une date de
 * construction et n'est pas utilisée). Fonctions pures, sans GLPI.
 *
 * @phpstan-type Age array{created: string, source: string, days: int|null, is_old: bool, threshold: int}
 */
final class ImageAge
{
    public const SOURCE_WUD = 'wud';
    public const SOURCE_DOCKER = 'docker';
    public const SOURCE_HARBOR = 'harbor';

    /** Ordre de préférence des sources. */
    public const SOURCES = [self::SOURCE_WUD, self::SOURCE_DOCKER, self::SOURCE_HARBOR];

    /**
     * Date ISO 8601 (« 2026-10-01T08:00:00.000Z ») => « Y-m-d H:i:s » dans le fuseau de PHP ; null
     * si absente, illisible ou antérieure à 1971 (« 0001-01-01T00:00:00Z » : date inconnue).
     */
    public static function fromIso(mixed $value): ?string
    {
        if (!is_string($value) || trim($value) === '' || str_starts_with(trim($value), '0001-')) {
            return null;
        }
        try {
            $date = new DateTimeImmutable(trim($value));
        } catch (\Exception) {
            return null;
        }

        return self::format($date);
    }

    /**
     * Horodatage Unix en secondes (champ `Created` de l'API Docker Engine) => « Y-m-d H:i:s » ; null
     * si absent, nul ou négatif.
     */
    public static function fromTimestamp(mixed $value): ?string
    {
        if (is_string($value) && ctype_digit($value)) {
            $value = (int) $value;
        }
        if (!is_int($value) || $value <= 0) {
            return null;
        }

        return self::format((new DateTimeImmutable('@' . $value)));
    }

    /**
     * Jours entiers écoulés depuis la création ; 0 pour une date à venir (horloges décalées), null
     * sans date lisible.
     */
    public static function days(?string $created, DateTimeImmutable $now): ?int
    {
        if ($created === null || $created === '') {
            return null;
        }
        try {
            $date = new DateTimeImmutable($created, new DateTimeZone(date_default_timezone_get()));
        } catch (\Exception) {
            return null;
        }
        $seconds = $now->getTimestamp() - $date->getTimestamp();

        return $seconds <= 0 ? 0 : intdiv($seconds, 86400);
    }

    /**
     * Âge retenu : première source connue dans l'ordre de SOURCES. Ancienne au-delà de `threshold`
     * jours (strictement) ; seuil 0 : jamais signalée.
     *
     * @param array<string, string|null> $dates Source => date « Y-m-d H:i:s » ou null.
     * @return Age
     */
    public static function evaluate(array $dates, int $threshold, DateTimeImmutable $now): array
    {
        foreach (self::SOURCES as $source) {
            $created = $dates[$source] ?? null;
            $days = self::days($created, $now);
            if ($days !== null) {
                return [
                    'created'   => (string) $created,
                    'source'    => $source,
                    'days'      => $days,
                    'is_old'    => $threshold > 0 && $days > $threshold,
                    'threshold' => $threshold,
                ];
            }
        }

        return ['created' => '', 'source' => '', 'days' => null, 'is_old' => false, 'threshold' => $threshold];
    }

    private static function format(DateTimeImmutable $date): ?string
    {
        if ((int) $date->format('Y') < 1971) {
            return null;
        }

        return $date->setTimezone(new DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }
}

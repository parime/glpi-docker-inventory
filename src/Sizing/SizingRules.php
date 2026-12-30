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

namespace GlpiPlugin\Dockerinventory\Sizing;

/**
 * Écart entre ce qu'un service réserve et ce qu'il consomme (#93). Fonctions pures, sans GLPI.
 *
 * La consommation retenue est la plus haute mesurée, sur l'instance la plus chargée ; elle est comparée à
 * la réservation, sinon à la limite. Rien n'est conclu sous le nombre de mesures ou la durée minimale, et
 * un écart trop petit pour compter (MIN_GAP_*) n'est pas signalé.
 *
 * @phpstan-import-type Reserved from ResourceMapper
 * @phpstan-type Summary array{samples: int, cpu_samples: int, cpu_avg: int|null, cpu_max: int|null,
 *     mem_avg: int, mem_max: int, first_at: string, last_at: string}
 * @phpstan-type Values array{threshold: int, min_samples: int, min_days: int}
 * @phpstan-type Verdict array{status: string, resources: array<string, string>}
 */
final class SizingRules
{
    /** Réservations jamais lues (source qui ne les donne pas, ou service pas encore réimporté). */
    public const UNKNOWN = '';
    public const OVERSIZED = 'oversized';
    public const ABOVE = 'above';
    public const FIT = 'fit';
    /** Ni réservation ni limite : rien à comparer. */
    public const NO_REFERENCE = 'no_reference';
    public const NO_MEASURE = 'no_measure';
    public const INSUFFICIENT = 'insufficient';

    public const LIMITS_NONE = 'none';
    public const LIMITS_PARTIAL = 'partial';
    public const LIMITS_FULL = 'full';

    public const CPU = 'cpu';
    public const MEMORY = 'mem';

    /** Écart minimal signalé : 0,05 cœur, 64 Mio. */
    public const MIN_GAP_CPU = 50000;
    public const MIN_GAP_MEMORY = 67108864;

    /** Verdicts d'une ressource, du plus utile à signaler au moins utile. */
    private const PRIORITY = [
        self::OVERSIZED, self::ABOVE, self::FIT, self::INSUFFICIENT, self::NO_MEASURE, self::NO_REFERENCE,
    ];

    /**
     * @param Reserved|null $reserved
     * @param Summary|null $usage
     * @param Values $settings
     * @return Verdict
     */
    public static function assess(?array $reserved, ?array $usage, array $settings): array
    {
        if ($reserved === null) {
            return ['status' => self::UNKNOWN, 'resources' => []];
        }
        $resources = [
            self::CPU    => self::resource(
                $reserved['cpu_request'],
                $reserved['cpu_limit'],
                $usage['cpu_max'] ?? null,
                $usage['cpu_samples'] ?? 0,
                self::days($usage),
                $settings,
                self::MIN_GAP_CPU
            ),
            self::MEMORY => self::resource(
                $reserved['mem_request'],
                $reserved['mem_limit'],
                $usage['mem_max'] ?? null,
                $usage['samples'] ?? 0,
                self::days($usage),
                $settings,
                self::MIN_GAP_MEMORY
            ),
        ];
        foreach (self::PRIORITY as $status) {
            if (in_array($status, $resources, true)) {
                return ['status' => $status, 'resources' => $resources];
            }
        }

        return ['status' => self::UNKNOWN, 'resources' => $resources];
    }

    /**
     * Limites fixées : aucune, une sur deux, les deux ; vide si elles n'ont pas été lues.
     *
     * @param Reserved|null $reserved
     */
    public static function limits(?array $reserved): string
    {
        if ($reserved === null) {
            return '';
        }
        $set = (int) ($reserved['cpu_limit'] !== null) + (int) ($reserved['mem_limit'] !== null);

        return [self::LIMITS_NONE, self::LIMITS_PARTIAL, self::LIMITS_FULL][$set];
    }

    /**
     * Durée couverte par les mesures, en jours.
     *
     * @param Summary|null $usage
     */
    public static function days(?array $usage): float
    {
        return $usage === null
            ? 0.0
            : max(0, (int) strtotime($usage['last_at']) - (int) strtotime($usage['first_at'])) / 86400;
    }

    /**
     * @param Values $settings
     */
    private static function resource(
        ?int $request,
        ?int $limit,
        ?int $peak,
        int $samples,
        float $days,
        array $settings,
        int $minGap
    ): string {
        $reference = $request ?? $limit;

        return match (true) {
            $reference === null                      => self::NO_REFERENCE,
            $peak === null || $samples === 0         => self::NO_MEASURE,
            $samples < $settings['min_samples']
                || $days < $settings['min_days']     => self::INSUFFICIENT,
            $request !== null && $peak > $request    => self::ABOVE,
            $peak * 100 < $reference * $settings['threshold']
                && $reference - $peak >= $minGap     => self::OVERSIZED,
            default                                  => self::FIT,
        };
    }
}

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

namespace GlpiPlugin\Dockerinventory\Digest;

/**
 * Règles du récapitulatif périodique (#86), sans accès à la base : quand l'envoyer, quels constats sont
 * nouveaux par rapport à ce qui a déjà été annoncé, et comment les regrouper en lignes.
 *
 * Un constat porte une clé stable (service et vulnérabilité, version majeure, branche en fin de
 * support, date de retrait). Une clé annoncée n'est plus répétée. Quand la source ne donne que des
 * nombres (Harbor), le constat porte ces nombres : il est nouveau s'ils augmentent.
 *
 * @phpstan-type Fact array{section: string, key: string, services_id: int, service: string, stack: string,
 *     image: string, counts?: array{int, int}, data: array<string, string>}
 * @phpstan-type Known array<string, array{d: string, n?: array{int, int}}>
 * @phpstan-type Line array{section: string, services_id: int, service: string, stack: string, image: string,
 *     data: array<string, string>, critical: int, high: int, previous: array{int, int}|null,
 *     cves: list<string>}
 */
final class DigestRules
{
    public const SECTION_VULNERABILITIES = 'vulnerabilities';
    public const SECTION_VERSIONS = 'versions';
    public const SECTION_EOL = 'eol';
    public const SECTION_RETIRED = 'retired';

    /** Rubriques, dans l'ordre d'affichage. */
    public const SECTIONS = [
        self::SECTION_VULNERABILITIES,
        self::SECTION_VERSIONS,
        self::SECTION_EOL,
        self::SECTION_RETIRED,
    ];

    public const PERIOD_DAILY = 'daily';
    public const PERIOD_WEEKLY = 'weekly';
    public const PERIOD_MONTHLY = 'monthly';

    /** Périodicités, et le décalage de date correspondant. */
    public const PERIODS = [
        self::PERIOD_DAILY   => '1 day',
        self::PERIOD_WEEKLY  => '7 days',
        self::PERIOD_MONTHLY => '1 month',
    ];

    /** Lignes au plus par rubrique dans un message ; le nombre total reste affiché. */
    public const MAX_LINES = 50;

    /** Un constat disparu est gardé en mémoire ce nombre de jours : une lecture manquée ne le répète pas. */
    public const MEMORY_DAYS = 90;

    /**
     * Le récapitulatif est-il à faire aujourd'hui ? Comparaison de jours, pas d'heures : la tâche
     * automatique ne passe jamais exactement à la même heure.
     */
    public static function isDue(string $lastRun, string $period, string $today): bool
    {
        return $lastRun === '' || substr($today, 0, 10) >= self::shift($lastRun, '+', $period);
    }

    /**
     * Début de la période qui finit aujourd'hui (premier récapitulatif d'une entité).
     */
    public static function periodStart(string $period, string $today): string
    {
        return self::shift($today, '-', $period);
    }

    private static function shift(string $date, string $sign, string $period): string
    {
        $offset = self::PERIODS[$period] ?? self::PERIODS[self::PERIOD_WEEKLY];

        return date('Y-m-d', (int) strtotime(substr($date, 0, 10) . ' ' . $sign . $offset));
    }

    /**
     * Constats jamais annoncés, ou dont un nombre a augmenté.
     *
     * @param list<Fact> $facts
     * @param Known $known
     * @return list<Fact>
     */
    public static function fresh(array $facts, array $known): array
    {
        return array_values(array_filter($facts, static function (array $fact) use ($known): bool {
            $before = $known[$fact['key']] ?? null;
            if (!isset($fact['counts'])) {
                return $before === null;
            }
            [$critical, $high] = $fact['counts'];
            [$oldCritical, $oldHigh] = $before['n'] ?? [0, 0];

            return $critical > $oldCritical || $high > $oldHigh;
        }));
    }

    /**
     * Mémoire après un récapitulatif : constats du jour, et constats disparus depuis moins de
     * MEMORY_DAYS jours.
     *
     * @param Known $known
     * @param list<Fact> $facts
     * @return Known
     */
    public static function remember(array $known, array $facts, string $today): array
    {
        $today = substr($today, 0, 10);
        $limit = date('Y-m-d', (int) strtotime($today . ' -' . self::MEMORY_DAYS . ' days'));
        $known = array_filter($known, static fn (array $entry): bool => $entry['d'] >= $limit);
        foreach ($facts as $fact) {
            $known[$fact['key']] = ['d' => $today] + (isset($fact['counts']) ? ['n' => $fact['counts']] : []);
        }

        return $known;
    }

    /**
     * Mémoire lue en base ; une valeur illisible vaut une mémoire vide.
     *
     * @return Known
     */
    public static function decode(string $json): array
    {
        $known = [];
        $decoded = json_decode($json, true);
        foreach (is_array($decoded) ? $decoded : [] as $key => $entry) {
            if (!is_array($entry) || !is_string($entry['d'] ?? null)) {
                continue;
            }
            $known[(string) $key] = ['d' => $entry['d']];
            if (is_array($entry['n'] ?? null) && count($entry['n']) === 2) {
                [$critical, $high] = array_values($entry['n']);
                $known[(string) $key]['n'] = [(int) $critical, (int) $high];
            }
        }

        return $known;
    }

    /**
     * Lignes du message, par rubrique : les vulnérabilités d'un même service tiennent en une ligne.
     *
     * @param list<Fact> $fresh
     * @param Known $known
     * @return array<string, list<Line>> Rubriques qui ont au moins une ligne.
     */
    public static function lines(array $fresh, array $known): array
    {
        $grouped = [];
        foreach ($fresh as $fact) {
            $isVulnerability = $fact['section'] === self::SECTION_VULNERABILITIES;
            $group = $isVulnerability ? 'service-' . $fact['services_id'] : $fact['key'];
            $line = $grouped[$fact['section']][$group] ?? [
                'section'     => $fact['section'],
                'services_id' => $fact['services_id'],
                'service'     => $fact['service'],
                'stack'       => $fact['stack'],
                'image'       => $fact['image'],
                'data'        => $fact['data'],
                'critical'    => 0,
                'high'        => 0,
                'previous'    => null,
                'cves'        => [],
            ];
            if (isset($fact['counts'])) {
                [$line['critical'], $line['high']] = $fact['counts'];
                $line['previous'] = $known[$fact['key']]['n'] ?? null;
            } elseif ($isVulnerability) {
                $line[$fact['data']['severity'] === 'critical' ? 'critical' : 'high']++;
                $line['cves'][] = $fact['data']['cve'];
            }
            $grouped[$fact['section']][$group] = $line;
        }
        $lines = [];
        foreach (self::SECTIONS as $section) {
            if (isset($grouped[$section])) {
                $lines[$section] = array_values($grouped[$section]);
            }
        }
        if (isset($lines[self::SECTION_VULNERABILITIES])) {
            // Les services les plus touchés d'abord.
            usort($lines[self::SECTION_VULNERABILITIES], static fn (array $a, array $b): int
                => [$b['critical'], $b['high'], $a['service']] <=> [$a['critical'], $a['high'], $b['service']]);
        }

        return $lines;
    }

    /**
     * Numéro majeur d'une version (« v17.2 » : 17), la version entière s'il n'y en a pas : une
     * version majeure n'est annoncée qu'une fois, pas à chacun de ses correctifs.
     */
    public static function major(string $tag): string
    {
        return preg_match('/^[vV]?(\d+)/', $tag, $match) === 1 ? $match[1] : $tag;
    }
}

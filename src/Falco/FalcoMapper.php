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

/**
 * Alertes de Falco (#202) : champs gardés, dédoublonnage et regroupement. Fonctions pures, sans GLPI.
 *
 * Champs lus, d'après https://falco.org/docs/concepts/outputs/channels/ (sortie JSON) et
 * https://falco.org/docs/reference/rules/supported-fields/ : time, rule, priority, source, hostname,
 * tags et, dans output_fields, container.id, container.name, container.image.repository, k8s.ns.name,
 * k8s.pod.name, proc.name, user.name.
 *
 * Le texte de l'alerte (output) et la ligne de commande (proc.cmdline) peuvent contenir un secret ou
 * une adresse : ils ne sortent jamais d'ici.
 *
 * @phpstan-type Alert array{key: string, rule: string, priority: int, source: string, hostname: string,
 *     container_uid: string, container_name: string, image: string, namespace: string, pod: string,
 *     process: string, user_name: string, tags: string, occurrences: int, first: int, last: int}
 */
final class FalcoMapper
{
    /**
     * Priorités, de la plus grave à la moins grave ; le rang (0 à 7) est enregistré.
     * https://falco.org/docs/concepts/rules/basic-elements/#priority
     */
    public const PRIORITIES = [
        'Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug',
    ];

    public const CRITICAL = 2;
    public const WARNING = 4;
    public const LOWEST = 7;

    /** Autre nom d'« Informational », accepté dans les règles de Falco. */
    private const INFO = 'Info';

    /** Champs d'une alerte absents ou sans objet (« host » : processus de l'hôte, hors conteneur). */
    private const NO_VALUE = ['', '<NA>', 'host'];

    /**
     * Rang d'une priorité, null si elle est inconnue.
     */
    public static function rank(mixed $priority): ?int
    {
        if (!is_string($priority)) {
            return null;
        }
        $name = ucfirst(strtolower(trim($priority)));
        $rank = array_search($name === self::INFO ? 'Informational' : $name, self::PRIORITIES, true);

        return $rank === false ? null : (int) $rank;
    }

    /**
     * Noms à demander à Falcosidekick-UI : cette priorité et les plus graves.
     *
     * @return list<string>
     */
    public static function names(int $lowest): array
    {
        $names = array_slice(self::PRIORITIES, 0, $lowest + 1);

        return in_array('Informational', $names, true) ? [...$names, self::INFO] : $names;
    }

    /**
     * Alertes nouvelles, regroupées : même règle, même priorité, même conteneur, pod, image et hôte.
     *
     * @param list<array<mixed>> $events
     * @param array<string, true> $seen Identifiants déjà comptés, complétés ici.
     * @param int $lowest Priorité la moins grave gardée.
     * @param int $now Une alerte datée du futur (horloge décalée) est ramenée à cette heure.
     * @return array{alerts: array<string, Alert>, new: int, unreadable: int, times: array<string, int>}
     *     `times` : identifiant et heure de chaque alerte lue, déjà comptée ou non.
     */
    public static function group(array $events, array &$seen, int $lowest, int $now): array
    {
        $alerts = [];
        $times = [];
        $new = 0;
        $unreadable = 0;
        foreach ($events as $event) {
            $rank = self::rank($event['priority'] ?? null);
            $time = is_string($event['time'] ?? null) ? strtotime($event['time']) : false;
            $rule = self::text($event['rule'] ?? null, 255);
            if ($rank === null || $time === false || $rule === '') {
                $unreadable++;
                continue;
            }
            $id = self::identifier($event);
            $time = min($time, $now);
            $times[$id] = $time;
            if (isset($seen[$id]) || $rank > $lowest) {
                continue;
            }
            $seen[$id] = true;
            $new++;
            $alert = self::map($event, $rule, $rank, $time);
            $known = $alerts[$alert['key']] ?? null;
            if ($known !== null) {
                // Processus et utilisateur : ceux de l'occurrence la plus récente.
                $recent = $time > $known['last'] ? $alert : $known;
                $alert = [
                    'occurrences' => $known['occurrences'] + 1,
                    'first'       => min($known['first'], $time),
                    'last'        => max($known['last'], $time),
                ] + $recent;
            }
            $alerts[$alert['key']] = $alert;
        }

        return ['alerts' => $alerts, 'new' => $new, 'unreadable' => $unreadable, 'times' => $times];
    }

    /**
     * Identifiant donné par Falcosidekick-UI, sinon empreinte de l'alerte.
     *
     * @param array<mixed> $event
     */
    private static function identifier(array $event): string
    {
        $uuid = $event['uuid'] ?? null;
        if (is_string($uuid) && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i', $uuid) === 1) {
            return strtolower($uuid);
        }

        return hash('sha256', (string) json_encode(
            [$event['time'], $event['rule'], $event['hostname'] ?? '', $event['output'] ?? ''],
            JSON_PARTIAL_OUTPUT_ON_ERROR
        ));
    }

    /**
     * @param array<mixed> $event
     * @return Alert
     */
    private static function map(array $event, string $rule, int $rank, int $time): array
    {
        $fields = is_array($event['output_fields'] ?? null) ? $event['output_fields'] : [];
        $tags = [];
        foreach (is_array($event['tags'] ?? null) ? $event['tags'] : [] as $tag) {
            $tag = self::text($tag, 64);
            if ($tag !== '') {
                $tags[] = $tag;
            }
        }
        $group = [
            'rule'           => $rule,
            'priority'       => $rank,
            'source'         => self::text($event['source'] ?? null, 64),
            'hostname'       => self::text($event['hostname'] ?? null, 255),
            'container_uid'  => self::field($fields, 'container.id', 64),
            'container_name' => ltrim(self::field($fields, 'container.name', 255), '/'),
            'image'          => self::field($fields, 'container.image.repository', 255),
            'namespace'      => self::field($fields, 'k8s.ns.name', 255),
            'pod'            => self::field($fields, 'k8s.pod.name', 255),
        ];

        return $group + [
            'key'         => hash('sha256', (string) json_encode(array_values($group), JSON_INVALID_UTF8_SUBSTITUTE)),
            'process'     => self::field($fields, 'proc.name', 64),
            'user_name'   => self::field($fields, 'user.name', 64),
            'tags'        => mb_substr(implode(', ', array_slice(array_unique($tags), 0, 20)), 0, 255),
            'occurrences' => 1,
            'first'       => $time,
            'last'        => $time,
        ];
    }

    /**
     * @param array<mixed> $fields
     */
    private static function field(array $fields, string $name, int $length): string
    {
        $value = self::text($fields[$name] ?? null, $length);

        return in_array($value, self::NO_VALUE, true) ? '' : $value;
    }

    /**
     * Texte sans caractère de contrôle, borné ; vide pour ce qui n'est pas un texte.
     */
    private static function text(mixed $value, int $length): string
    {
        if (!is_string($value) && !is_int($value)) {
            return '';
        }

        return mb_substr(trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', ' ', (string) $value)), 0, $length);
    }
}

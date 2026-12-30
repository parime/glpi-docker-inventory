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

namespace GlpiPlugin\Dockerinventory\Tests;

use GlpiPlugin\Dockerinventory\Falco\FalcoClient;

/**
 * Jeu fictif du faux Falcosidekick-UI (tests/mock-falco/fixture.json), servi en mémoire comme le fait
 * tests/mock-falco/server.py. Les erreurs sont levées comme celles du client HTTP de GLPI.
 */
final class FalcoFixture
{
    /**
     * @return array{version: array<string, string>, events: list<array<string, mixed>>}
     */
    public static function load(): array
    {
        /** @var array{version: array<string, string>, events: list<array<string, mixed>>} */
        return json_decode((string) file_get_contents(__DIR__ . '/mock-falco/fixture.json'), true);
    }

    /**
     * Alertes datées d'après leur âge, comme les donne l'API.
     *
     * @param list<array<string, mixed>> $events
     * @return list<array<string, mixed>>
     */
    public static function dated(array $events, int $now): array
    {
        return array_map(static function (array $event) use ($now): array {
            $time = $now - (int) ($event['ago'] ?? 0);
            unset($event['ago']);

            return $event + ['time' => gmdate('Y-m-d\TH:i:s', $time) . '.123456789Z'];
        }, $events);
    }

    /**
     * @param list<array<string, mixed>> $events Alertes de dated(), relues à chaque appel.
     * @param int $status Code HTTP d'erreur, 0 : aucune.
     * @param list<array{string, array<string, scalar>, array<string, string>}> $calls
     */
    public static function client(
        array &$events,
        int &$now,
        int &$status,
        array &$calls = [],
        string $user = '',
        string $password = ''
    ): FalcoClient {
        $state = ['events' => &$events, 'now' => &$now, 'status' => &$status, 'calls' => &$calls];
        $transport = static function (string $url, array $query, array $headers) use ($state): string {
            $state['calls'][] = [(string) parse_url($url, PHP_URL_PATH), $query, $headers];
            if ($state['status'] > 0) {
                throw new \RuntimeException(sprintf('HTTP %d returned for "%s".', $state['status'], $url));
            }
            if (!isset($query['since'])) {
                return (string) json_encode(self::load()['version']);
            }
            $since = $state['now'] - (int) $query['since'];
            $found = array_values(array_filter(
                $state['events'],
                static fn (array $event): bool => strtotime((string) $event['time']) >= $since
                    && in_array($event['priority'], explode(',', (string) $query['priority']), true)
            ));
            usort($found, static fn (array $a, array $b): int => $b['time'] <=> $a['time']);
            $offset = ((int) $query['page'] - 1) * (int) $query['limit'];

            return (string) json_encode([
                'results'    => array_slice($found, $offset, (int) $query['limit']),
                'statistics' => ['all' => count($found)],
            ]);
        };

        return new FalcoClient('https://falco.exemple.test:2802/', $user, $password, $transport);
    }
}

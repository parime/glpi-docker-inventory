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

/**
 * Jeu de données fictif du faux Portainer (tests/mock-portainer/fixture.json), servi en mémoire
 * comme le fait tests/mock-portainer/server.py : environnement Swarm (1), hôte Docker autonome (2),
 * Kubernetes ignoré (3) ; utilisateurs, équipes, groupes et jetons d'API de la revue des accès (#81).
 */
final class PortainerFixture
{
    /**
     * @return array<string, mixed>
     */
    public static function load(): array
    {
        $data = json_decode((string) file_get_contents(__DIR__ . '/mock-portainer/fixture.json'), true);

        return is_array($data) ? $data : [];
    }

    /**
     * Corps de la réponse à un chemin de l'API Portainer. Les erreurs sont levées comme celles du
     * client HTTP de GLPI (« HTTP 503 returned... »), que PortainerException traduit.
     *
     * Revue des accès (#81) : $standard simule le jeton d'un utilisateur standard, à qui Portainer
     * refuse la liste des utilisateurs (403) et ne montre que ses propres jetons.
     *
     * @param array<string, mixed> $fixture
     */
    public static function respond(array $fixture, string $path, bool $standard = false): string
    {
        $access = $fixture['access'] ?? [];
        $me = $standard ? $access['me_standard'] : $access['me'];
        $routes = [
            '/api/settings/public' => $access['settings_public'] ?? [],
            '/api/users/me'        => $me,
            '/api/teams'           => $access['teams'] ?? [],
            '/api/team_memberships' => $standard ? [] : ($access['team_memberships'] ?? []),
            '/api/endpoint_groups' => $access['endpoint_groups'] ?? [],
        ];
        if (array_key_exists($path, $routes)) {
            return (string) json_encode($routes[$path]);
        }
        if ($path === '/api/users') {
            if ($standard) {
                throw new \RuntimeException('HTTP 403 returned for "' . $path . '".');
            }

            return (string) json_encode($access['users']);
        }
        if (preg_match('#^/api/users/(\d+)/tokens$#', $path, $m) === 1) {
            $tokens = $access['tokens'][$m[1]] ?? null;
            if ($tokens === null || ($standard && (int) $m[1] !== (int) $me['Id'])) {
                throw new \RuntimeException('HTTP 403 returned for "' . $path . '".');
            }

            return (string) json_encode($tokens);
        }
        if ($path === '/api/endpoints') {
            return (string) json_encode($fixture['endpoints']);
        }
        if ($path === '/api/stacks') {
            return (string) json_encode($fixture['stacks']);
        }
        // Fichier d'une stack (#87) : refusé (403) pour une stack sans fichier dans le jeu de données.
        if (preg_match('#^/api/stacks/(\d+)/file$#', $path, $m) === 1) {
            $content = $fixture['stack_files'][$m[1]] ?? null;
            if ($content === null) {
                throw new \RuntimeException('HTTP 403 returned for "' . $path . '".');
            }

            return (string) json_encode(['StackFileContent' => $content]);
        }
        if (preg_match('#^/api/endpoints/(\d+)/docker/(services|nodes|tasks|networks)$#', $path, $m) === 1) {
            $endpoint = $fixture['docker'][$m[1]] ?? null;
            if (!is_array($endpoint)) {
                throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
            }
            if (($endpoint['podman'] ?? false) && $m[2] === 'services') {
                // Podman n'a pas de Swarm et répond 404, pas 503 (relevé sur Podman 6.2.1).
                throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
            }
            if (!($endpoint['swarm'] ?? false)) {
                // Docker répond 503 « This node is not a swarm manager » hors Swarm.
                throw new \RuntimeException('HTTP 503 returned for "' . $path . '".');
            }

            return (string) json_encode($endpoint[$m[2]]);
        }
        // Consommation (#93) : compteurs d'un conteneur en marche, à l'heure de GLPI.
        if (preg_match('#^/api/endpoints/(\d+)/docker/containers/([0-9a-f]+)/stats$#', $path, $m) === 1) {
            $stats = $fixture['docker'][$m[1]]['stats'][$m[2]] ?? null;
            if ($stats === null) {
                throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
            }

            return (string) json_encode(self::stats($stats));
        }
        $standalone = '#^/api/endpoints/(\d+)/docker/'
            . '(info|version|containers/json|images/json|containers/([0-9a-f]+)/json)$#';
        if (preg_match($standalone, $path, $m) === 1) {
            $endpoint = $fixture['docker'][$m[1]] ?? null;
            if (!is_array($endpoint)) {
                throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
            }
            if (($m[3] ?? '') !== '') {
                $detail = $endpoint['inspect'][$m[3]] ?? null;
                if ($detail === null) {
                    throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
                }

                return (string) json_encode($detail);
            }
            $key = explode('/', $m[2])[0];

            return (string) json_encode($endpoint[$key] ?? ($key === 'info' ? new \stdClass() : []));
        }

        throw new \RuntimeException('HTTP 404 returned for "' . $path . '".');
    }

    /**
     * Réponse de GET /containers/{id}/stats?stream=false&one-shot=true, réduite aux champs lus, d'après
     * https://docs.docker.com/reference/api/engine/version/v1.47/#tag/Container/operation/ContainerStats :
     * « total_usage » est un cumul en nanosecondes, ici celui d'un conteneur au débit constant.
     *
     * @param array{cores: float, usage: int, inactive_file: int} $stats
     * @return array<string, mixed>
     */
    private static function stats(array $stats): array
    {
        $now = (int) strtotime((string) ($_SESSION['glpi_currenttime'] ?? 'now'));

        return [
            'read'         => gmdate('Y-m-d\TH:i:s', $now) . '.000000000Z',
            'cpu_stats'    => ['cpu_usage' => [
                'total_usage' => (int) round(($now - 1700000000) * $stats['cores'] * 1e9),
            ]],
            'memory_stats' => [
                'usage' => $stats['usage'],
                'stats' => ['inactive_file' => $stats['inactive_file']],
            ],
        ];
    }
}

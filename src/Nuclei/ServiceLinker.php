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

namespace GlpiPlugin\Dockerinventory\Nuclei;

/**
 * Rattachement d'un constat Nuclei à un service exposé (#74), fonctions pures : route d'entrée (hôte
 * et chemin le plus précis), sinon port publié (nom ou adresse du nœud), sinon hôte seul. Rien n'est
 * deviné au-delà : sans correspondance, le constat reste « non rattaché ».
 *
 * @phpstan-type Endpoint array{service: int, kind: string, hosts: list<string>, port: int, path: string}
 */
final class ServiceLinker
{
    public const KIND_ROUTE = 'route';
    public const KIND_PORT = 'port';

    /** Même hôte et même chemin qu'une route d'entrée. */
    public const METHOD_ROUTE = 'route';
    /** Même port publié, sur un nœud qui porte ce nom ou cette adresse. */
    public const METHOD_PORT = 'port';
    /** Hôte d'une route, mais sur un autre port : à vérifier. */
    public const METHOD_HOST = 'host';

    /** Ports des points d'entrée web : le port réel d'une route n'est pas connu. */
    private const WEB_PORTS = [0, 80, 443];

    /** Types de modèles Nuclei qui visent un nom d'hôte ou un service web. */
    private const WEB_TYPES = ['http', 'headless', 'ssl', 'websocket', 'dns'];

    /**
     * @param array{host: string, ip: string, port: int, path: string, type: string} $finding
     * @param list<Endpoint> $endpoints
     * @return array<int, string> Service => méthode ; plusieurs services à égalité, vide sans correspondance.
     */
    public static function link(array $finding, array $endpoints): array
    {
        $length = -1;
        $routes = [];
        $byHost = [];
        $byIp = [];
        foreach ($endpoints as $endpoint) {
            if ($endpoint['kind'] === self::KIND_ROUTE) {
                $path = rtrim($endpoint['path'], '/');
                if (
                    !self::hostMatches($finding['host'], $endpoint['hosts'])
                    || !self::pathMatches($finding['path'], $path) || strlen($path) < $length
                ) {
                    continue;
                }
                if (strlen($path) > $length) {
                    $length = strlen($path);
                    $routes = [];
                }
                $routes[$endpoint['service']] = true;
            } elseif ($endpoint['port'] > 0 && $endpoint['port'] === $finding['port']) {
                if (in_array($finding['host'], $endpoint['hosts'], true)) {
                    $byHost[$endpoint['service']] = self::METHOD_PORT;
                } elseif ($finding['ip'] !== '' && in_array($finding['ip'], $endpoint['hosts'], true)) {
                    $byIp[$endpoint['service']] = self::METHOD_PORT;
                }
            }
        }
        if ($routes !== [] && in_array($finding['port'], self::WEB_PORTS, true)) {
            return array_map(static fn (bool $x): string => self::METHOD_ROUTE, $routes);
        }
        if ($byHost !== []) {
            return $byHost;
        }
        if ($routes !== [] && in_array($finding['type'], self::WEB_TYPES, true)) {
            return array_map(static fn (bool $x): string => self::METHOD_HOST, $routes);
        }

        return $byIp;
    }

    /**
     * @param list<string> $hosts « *.example.com » couvre un seul niveau, comme un ingress Kubernetes.
     */
    private static function hostMatches(string $host, array $hosts): bool
    {
        $dot = strpos($host, '.');

        return $host !== '' && (in_array($host, $hosts, true)
            || ($dot !== false && in_array('*' . substr($host, $dot), $hosts, true)));
    }

    private static function pathMatches(string $path, string $prefix): bool
    {
        return $prefix === '' || $path === $prefix || str_starts_with($path, $prefix . '/');
    }
}

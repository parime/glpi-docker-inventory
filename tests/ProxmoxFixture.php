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

use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxClient;

/**
 * Jeu fictif du faux Proxmox VE (tests/mock-proxmox/fixture.json), servi en mémoire comme le fait
 * tests/mock-proxmox/server.py. Les erreurs sont levées comme celles du client HTTP de GLPI.
 */
final class ProxmoxFixture
{
    public const TOKEN_ID = ProxmoxClient::EXAMPLE_TOKEN_ID;

    public const SECRET = 'aaaaaaaa-bbb-cccc-dddd-ef0123456789';

    /**
     * @return array<string, mixed>
     */
    public static function load(): array
    {
        $data = json_decode((string) file_get_contents(__DIR__ . '/mock-proxmox/fixture.json'), true);

        return is_array($data) ? $data : [];
    }

    /**
     * @param array<string, mixed> $data Chemin => contenu de « data ».
     * @param array<string, int> $fail Fin de chemin => code HTTP.
     * @param list<array{string, array<string, scalar>, array<string, string>}>|null $calls
     */
    public static function client(array $data, array $fail = [], ?array &$calls = null): ProxmoxClient
    {
        $transport = static function (string $url, array $query, array $headers) use ($data, $fail, &$calls): string {
            $path = rawurldecode(substr((string) parse_url($url, PHP_URL_PATH), strlen('/api2/json')));
            $calls[] = [$path, $query, $headers];
            foreach ($fail as $end => $code) {
                if (str_ends_with($path, $end)) {
                    throw new \RuntimeException(sprintf('HTTP %d returned for "%s".', $code, $url));
                }
            }
            if (!array_key_exists($path, $data)) {
                $code = str_ends_with($path, '/status/current') ? 500 : 404;
                throw new \RuntimeException(sprintf('HTTP %d returned for "%s".', $code, $url));
            }

            return (string) json_encode(['data' => $data[$path]]);
        };

        return new ProxmoxClient('https://proxmox.exemple.test:8006/', self::TOKEN_ID, self::SECRET, null, $transport);
    }
}

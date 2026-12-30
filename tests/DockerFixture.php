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

use GlpiPlugin\Dockerinventory\Docker\EngineClient;

/**
 * Moteur Docker joint directement (#79) : les environnements du faux Portainer (PortainerFixture), dont
 * l'API Docker est la même, servis sans le préfixe de Portainer. 1 : gestionnaire Swarm ; 2 : hôte seul.
 */
final class DockerFixture
{
    public const HOST = 2;
    public const SWARM = 1;

    /**
     * Réponse de GET /version, d'après https://docs.docker.com/reference/api/engine/version/v1.47/#tag/System
     */
    public const VERSION = [
        'Version'    => '27.3.1',
        'ApiVersion' => '1.47',
        'Components' => [['Name' => 'Engine', 'Version' => '27.3.1']],
    ];

    /**
     * Réponse de Podman, d'après
     * https://github.com/containers/podman/blob/v5.7.0/pkg/api/handlers/compat/version.go (relevée sur Podman 6.2.1).
     */
    public const PODMAN_VERSION = [
        'Version'    => '6.2.1',
        'ApiVersion' => '1.44',
        'Components' => [
            ['Name' => 'Podman Engine', 'Version' => '6.2.1'],
            ['Name' => 'Conmon', 'Version' => 'conmon version 2.1.13'],
        ],
    ];

    /** Conteneur technique (« infra ») d'un pod, tel que Podman le liste. */
    public const PODMAN_INFRA = [
        'Id' => '17700677b9c0', 'Names' => ['/ecc030ca0c69-infra'], 'Image' => '', 'ImageID' => 'sha256:',
        'State' => 'created', 'Labels' => [],
    ];

    /**
     * @param array<string, mixed> $info Valeurs de /info ajoutées ou remplacées.
     * @param list<string> $calls Chemins demandés.
     * @param list<string> $refused Chemins refusés (403), comme par un proxy en lecture.
     * @param array<string, mixed> $replies Réponses imposées, par chemin.
     */
    public static function client(
        int $endpoint = self::HOST,
        array $info = [],
        array &$calls = [],
        array $refused = [],
        array $replies = []
    ): EngineClient {
        $fixture = PortainerFixture::load();
        $info += $endpoint === self::SWARM
            ? ['ServerVersion' => '27.3.1', 'Swarm' => ['LocalNodeState' => 'active', 'ControlAvailable' => true]]
            : ['Swarm' => ['LocalNodeState' => 'inactive', 'ControlAvailable' => false]];
        $transport = static function (string $url) use ($endpoint, $info, $fixture, &$calls, $refused, $replies) {
            $path = (string) parse_url($url, PHP_URL_PATH);
            $calls[] = $path;
            if (in_array($path, $refused, true)) {
                throw new \RuntimeException('HTTP 403 returned for "' . $path . '".');
            }
            $replies += ['/version' => self::VERSION];
            if (isset($replies[$path])) {
                return (string) json_encode($replies[$path]);
            }
            $prefix = '/api/endpoints/' . $endpoint . '/docker';
            $body = PortainerFixture::respond($fixture, $prefix . $path);

            return $path === '/info' ? (string) json_encode($info + (array) json_decode($body, true)) : $body;
        };

        return new EngineClient('https://docker.exemple.test:2376', 'Docker fictif', null, null, $transport);
    }

    /**
     * Certificat client autosigné et sa clé, produits à l'exécution.
     *
     * @return array{certificate: string, key: string}
     */
    public static function identity(string $passphrase = ''): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $request = openssl_csr_new(['commonName' => 'glpi'], $key);
        openssl_x509_export(openssl_csr_sign($request, null, $key, 2), $certificate);
        openssl_pkey_export($key, $pem, $passphrase === '' ? null : $passphrase);

        return ['certificate' => trim((string) $certificate), 'key' => trim((string) $pem)];
    }
}

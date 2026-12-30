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

namespace GlpiPlugin\Dockerinventory\Docker;

use GlpiPlugin\Dockerinventory\Compat\ClientIdentity;
use GlpiPlugin\Dockerinventory\Connection;

/**
 * Réglages et test d'une connexion directe à un moteur Docker ou Podman (#79).
 */
final class EngineConnection
{
    /**
     * Contrôle le certificat d'autorité, le certificat client et sa clé privée. Le certificat client et la
     * clé vont ensemble, et seulement en HTTPS. La clé est rendue en clair : l'appelant la chiffre.
     *
     * @param array<string, mixed> $input
     * @param string $savedCertificate Certificat client enregistré.
     * @param string $savedKey Clé privée enregistrée, déchiffrée.
     * @return array<string, mixed>|string Valeurs à enregistrer, ou message d'erreur.
     */
    public static function prepare(
        #[\SensitiveParameter]
        array $input,
        string $savedCertificate,
        #[\SensitiveParameter]
        string $savedKey,
        bool $http
    ): array|string {
        foreach (['ca_certificate', 'client_certificate'] as $field) {
            if (!array_key_exists($field, $input)) {
                continue;
            }
            $text = trim((string) $input[$field]);
            if (ClientIdentity::hasPrivateKey($text)) {
                return __(
                    'Une clé privée a été collée dans un champ de certificat : la coller dans « Clé privée ».',
                    'dockerinventory'
                );
            }
            $pem = ClientIdentity::certificatesOf($text);
            if ($text !== '' && !Connection::isCertificate($pem)) {
                return __(
                    'Certificat invalide : coller le contenu PEM (-----BEGIN CERTIFICATE-----...).',
                    'dockerinventory'
                );
            }
            $input[$field] = $pem;
        }
        $key = trim((string) ($input['api_key'] ?? ''));
        if (!empty($input['_clear_api_key'])) {
            $key = $savedKey = '';
            $input['client_certificate'] = '';
        } elseif ($key !== '') {
            $key = (string) ClientIdentity::privateKeyOf($key);
            if ($key === '') {
                return __(
                    'Clé privée illisible : coller le contenu PEM d’une clé sans phrase secrète.',
                    'dockerinventory'
                );
            }
        }
        $input['api_key'] = $key;
        $key = $key !== '' ? $key : $savedKey;
        $certificate = (string) ($input['client_certificate'] ?? $savedCertificate);
        if ($certificate === '' && $key === '') {
            return $input;
        }

        return match (true) {
            $certificate === '' || $key === '' => __(
                'Le certificat client et sa clé privée vont ensemble : renseigner les deux, ou aucun.',
                'dockerinventory'
            ),
            $http => __(
                'Un certificat client demande HTTPS : désactiver « Utiliser HTTP », ou effacer le certificat.',
                'dockerinventory'
            ),
            !ClientIdentity::matches($certificate, $key) => __(
                'La clé privée ne correspond pas au certificat client.',
                'dockerinventory'
            ),
            default => $input,
        };
    }

    /**
     * « Tester la connexion » : version du moteur, puis chaque liste que l'import lit.
     *
     * @return array{ok: bool, message: string, warning?: bool}
     */
    public static function test(EngineClient $client): array
    {
        $id = EngineClient::ENDPOINT_ID;
        $path = '/version';
        try {
            $version = $client->version();
            $path = '/info';
            $manager = $client->isSwarmManager();
            $reads = $manager
                ? ['services' => '/services', 'nodes' => '/nodes', 'tasks' => '/tasks', 'networks' => '/networks']
                : ['containers' => '/containers/json', 'images' => '/images/json'];
            $counts = [];
            foreach ($reads as $method => $path) {
                $counts[$method] = count($client->$method($id));
            }
            $worker = $client->isSwarmWorker();
        } catch (EngineException $e) {
            $code = $e->getMessage();

            return ['ok' => false, 'message' => $path . ' : ' . (Connection::errorLabels()[$code] ?? $code)];
        }
        $message = sprintf(
            $manager
                ? __('Connexion réussie : %1$s (API %2$s), gestionnaire Swarm, %3$d service(s).', 'dockerinventory')
                : __('Connexion réussie : %1$s (API %2$s), %3$d conteneur(s).', 'dockerinventory'),
            $version['product'] . ' ' . $version['version'],
            $version['api'],
            (int) reset($counts)
        );
        if (!$worker) {
            return ['ok' => true, 'warning' => false, 'message' => $message];
        }

        return ['ok' => true, 'warning' => true, 'message' => $message . ' ' . __(
            'Ce nœud Swarm n’est pas gestionnaire : connectez un gestionnaire pour lire les services du cluster.',
            'dockerinventory'
        )];
    }
}

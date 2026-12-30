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

namespace GlpiPlugin\Dockerinventory\Compat;

/**
 * Certificat client et sa clé privée (TLS mutuel, #79). Les deux restent en mémoire et passent à cURL
 * sans fichier : la clé n'est jamais écrite en clair sur le disque.
 */
final class ClientIdentity
{
    private const CERTIFICATE = '/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s';
    private const PRIVATE_KEY = '/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.+?-----END (?:[A-Z]+ )?PRIVATE KEY-----/s';

    public function __construct(
        public readonly string $certificate,
        #[\SensitiveParameter]
        private readonly string $key
    ) {
    }

    /**
     * Options cURL, communes aux clients de GLPI 11 (Guzzle) et 12 (Symfony).
     *
     * @return array<int, string>
     */
    public function curlOptions(): array
    {
        return [CURLOPT_SSLCERT_BLOB => $this->certificate, CURLOPT_SSLKEY_BLOB => $this->key];
    }

    /**
     * Certificats seuls d'un texte PEM, sans le texte qui les entoure ; vide s'il n'y en a pas.
     */
    public static function certificatesOf(#[\SensitiveParameter] string $pem): string
    {
        preg_match_all(self::CERTIFICATE, str_replace("\r\n", "\n", $pem), $matches);

        return implode("\n", $matches[0]);
    }

    /**
     * Le texte contient-il une clé privée ? Un fichier « cert.pem » peut la porter avec le certificat :
     * elle ne doit jamais finir dans un champ affiché.
     */
    public static function hasPrivateKey(#[\SensitiveParameter] string $pem): bool
    {
        return str_contains($pem, 'PRIVATE KEY-----');
    }

    /**
     * Clé privée PEM exploitable sans phrase secrète, ou null.
     */
    public static function privateKeyOf(#[\SensitiveParameter] string $pem): ?string
    {
        if (preg_match(self::PRIVATE_KEY, str_replace("\r\n", "\n", $pem), $match) !== 1) {
            return null;
        }

        return @openssl_pkey_get_private($match[0], '') === false ? null : $match[0];
    }

    /**
     * La clé est-elle celle du premier certificat ?
     */
    public static function matches(string $certificate, #[\SensitiveParameter] string $key): bool
    {
        return @openssl_x509_check_private_key($certificate, $key);
    }
}

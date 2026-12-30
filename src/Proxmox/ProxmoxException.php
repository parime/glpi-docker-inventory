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

namespace GlpiPlugin\Dockerinventory\Proxmox;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\UrlNotAllowedException;

/**
 * Échec d'un appel à l'API de Proxmox VE. Le message est un code stable (libellé dans
 * ProxmoxImporter::errorLabels()), jamais le texte d'origine : il ne peut contenir ni le secret du
 * jeton ni une réponse arbitraire du serveur.
 */
final class ProxmoxException extends \RuntimeException
{
    public const UNAUTHORIZED = 'pve_unauthorized';
    public const FORBIDDEN = 'pve_forbidden';
    public const NOT_FOUND = 'pve_not_found';
    public const SERVER_ERROR = 'pve_server_error';
    public const PRIVATE_NETWORK = 'pve_private_network';
    /** GLPI 11 : adresse absente de GLPI_SERVERSIDE_URL_ALLOWLIST (voir Compat\Http). */
    public const URL_NOT_ALLOWED = Http::URL_NOT_ALLOWED;
    public const CERTIFICATE = 'pve_certificate';
    public const UNEXPECTED = 'pve_unexpected';
    public const UNREACHABLE = 'pve_unreachable';

    public static function fromThrowable(\Throwable $e): self
    {
        $code = [
            401 => self::UNAUTHORIZED,
            403 => self::FORBIDDEN,
            404 => self::NOT_FOUND,
            500 => self::SERVER_ERROR,
        ][Http::statusOf($e)] ?? null;

        return new self(match (true) {
            $e instanceof UrlNotAllowedException => self::URL_NOT_ALLOWED,
            // GLPI 12 : appel vers un réseau privé refusé (voir ProxmoxContext).
            str_contains($e->getMessage(), 'is blocked for') => self::PRIVATE_NETWORK,
            $code !== null => $code,
            Http::isCertificateError($e) => self::CERTIFICATE,
            // Autre code (nœud du cluster injoignable compris) : rien n'est conclu.
            default => self::UNREACHABLE,
        });
    }
}

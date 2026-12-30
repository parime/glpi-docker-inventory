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

namespace GlpiPlugin\Dockerinventory\Helm;

use GlpiPlugin\Dockerinventory\Compat\Http;

/**
 * Échec de la lecture de l'index d'un dépôt de charts. Le message est un code stable (constantes
 * ci-dessous), jamais le texte d'origine ni une réponse arbitraire du serveur.
 */
final class HelmException extends \RuntimeException
{
    public const NOT_FOUND = 'helm_not_found';
    public const REFUSED = 'helm_refused';
    public const REDIRECTED = 'helm_redirected';
    public const PRIVATE_NETWORK = 'helm_private_network';
    public const CERTIFICATE = 'helm_certificate';
    public const TOO_LARGE = 'helm_too_large';
    public const UNEXPECTED = 'helm_unexpected';
    public const UNREACHABLE = 'helm_unreachable';

    public static function fromThrowable(\Throwable $e): self
    {
        $status = Http::statusOf($e);

        return new self(match (true) {
            Http::isTooLarge($e)                                 => self::TOO_LARGE,
            $status === 404                                      => self::NOT_FOUND,
            in_array($status, [401, 403], true)                  => self::REFUSED,
            $status >= 300 && $status < 400                      => self::REDIRECTED,
            $status === 0 && Http::isCertificateError($e)        => self::CERTIFICATE,
            default => Http::failureCode($e, self::PRIVATE_NETWORK, [], self::UNREACHABLE),
        });
    }

    /**
     * @return array<string, string>
     */
    public static function labels(): array
    {
        return [
            Http::URL_NOT_ALLOWED => Http::urlNotAllowedLabel(),
            self::NOT_FOUND => __('Dépôt de charts : fichier index.yaml introuvable (404).', 'dockerinventory'),
            self::REFUSED => __(
                'Dépôt de charts : accès refusé (401 ou 403) ; seuls les dépôts sans mot de passe sont lus.',
                'dockerinventory'
            ),
            self::REDIRECTED => __(
                'Dépôt de charts : redirection non suivie ; indiquer l’adresse finale du dépôt.',
                'dockerinventory'
            ),
            self::PRIVATE_NETWORK => __(
                'Dépôt de charts : réseau privé refusé par GLPI (contexte HelmContext à autoriser).',
                'dockerinventory'
            ),
            self::CERTIFICATE => __(
                'Dépôt de charts : certificat non reconnu par les autorités du système.',
                'dockerinventory'
            ),
            self::TOO_LARGE => __('Dépôt de charts : index trop volumineux, non lu.', 'dockerinventory'),
            self::UNEXPECTED => __('Dépôt de charts : contenu d’index.yaml inattendu.', 'dockerinventory'),
            self::UNREACHABLE => __('Dépôt de charts injoignable (réseau, nom, délai...).', 'dockerinventory'),
        ];
    }
}

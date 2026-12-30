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

namespace GlpiPlugin\Dockerinventory\Install;

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Certificate;

/**
 * Rappel avant l'expiration d'un certificat TLS (#78) : modèle de notification et notification
 * active, adressée aux profils qui administrent la configuration de GLPI, créés une seule fois (un
 * modèle ou une notification modifiés par l'administrateur ne sont jamais réécrits). L'envoi suit le
 * réglage général des notifications de GLPI. La désinstallation supprime notification, modèle,
 * traductions et cibles.
 */
final class CertificateNotification
{
    public const NAME = 'Docker Inventory - TLS certificate expiring';

    /** Balises affichées avec leur libellé (##lang.certificate.x## : x), dans cet ordre. */
    public const FIELDS = ['host', 'port', 'subject', 'issuer', 'enddate', 'days', 'services', 'entity'];

    public static function install(): void
    {
        NotificationSeeder::install(
            Certificate::class,
            Certificate::EVENT_EXPIRING,
            self::NAME,
            self::content(...),
            NotificationSeeder::administrators()
        );
    }

    public static function uninstall(): void
    {
        NotificationSeeder::uninstall(Certificate::class);
    }

    /**
     * Sujet et contenus du modèle. Libellés et conduite à tenir sont des balises, traduites à
     * l'envoi dans la langue de chaque destinataire.
     *
     * @return array{language: string, subject: string, content_text: string, content_html: string}
     */
    public static function content(): array
    {
        $text = ['##certificate.action##', ''];
        foreach (self::FIELDS as $field) {
            $text[] = '##lang.certificate.' . $field . '## : ##certificate.' . $field . '##';
        }
        $text = array_merge($text, ['', '##certificate.advice##', '##certificate.url##']);

        return [
            'language'     => '',
            'subject'      => '##certificate.action## : ##certificate.host## (##certificate.enddate##)',
            'content_text' => implode("\n", $text),
            // Gabarit lu comme une chaîne : pendant l'installation, l'espace Twig @dockerinventory
            // n'est pas encore monté (GLPI ne le monte que pour les plugins actifs).
            'content_html' => TemplateRenderer::getInstance()->renderFromStringTemplate(
                (string) file_get_contents(dirname(__DIR__, 2) . '/templates/notification_certificate.html.twig'),
                ['fields' => self::FIELDS]
            ),
        ];
    }
}

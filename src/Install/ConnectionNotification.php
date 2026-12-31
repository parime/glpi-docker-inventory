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
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ReadFailure;

/**
 * Premier échec de lecture d'une connexion : modèle de notification et notification active, adressée aux
 * profils qui administrent la configuration de GLPI, créés une seule fois. L'envoi suit le réglage général
 * des notifications de GLPI. La désinstallation supprime notification, modèle, traductions et cibles.
 */
final class ConnectionNotification
{
    public const NAME = 'Docker Inventory - Connection read failed';

    /** Balises affichées avec leur libellé (##lang.connection.x## : x), dans cet ordre. */
    public const FIELDS = ['name', 'type', 'entity', 'date', 'reason', 'success'];

    public static function install(): void
    {
        NotificationSeeder::install(
            Connection::class,
            ReadFailure::EVENT,
            self::NAME,
            self::content(...),
            NotificationSeeder::administrators()
        );
    }

    public static function uninstall(): void
    {
        NotificationSeeder::uninstall(Connection::class);
    }

    /**
     * Sujet et contenus du modèle. Libellés et conduite à tenir sont des balises, traduites à
     * l'envoi dans la langue de chaque destinataire.
     *
     * @return array{language: string, subject: string, content_text: string, content_html: string}
     */
    public static function content(): array
    {
        $text = ['##connection.action##', ''];
        foreach (self::FIELDS as $field) {
            $text[] = '##lang.connection.' . $field . '## : ##connection.' . $field . '##';
        }
        $text = array_merge($text, ['', '##connection.advice##', '##connection.url##']);

        return [
            'language'     => '',
            'subject'      => '##connection.action## : ##connection.name##',
            'content_text' => implode("\n", $text),
            // Gabarit lu comme une chaîne : pendant l'installation, l'espace Twig @dockerinventory
            // n'est pas encore monté (GLPI ne le monte que pour les plugins actifs).
            'content_html' => TemplateRenderer::getInstance()->renderFromStringTemplate(
                (string) file_get_contents(dirname(__DIR__, 2) . '/templates/notification_connection.html.twig'),
                ['fields' => self::FIELDS]
            ),
        ];
    }
}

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
     * @return array{language: string, subject: string, content_text: string, content_html: string}
     */
    public static function content(): array
    {
        return NotificationSeeder::content(
            'connection',
            '##connection.action## : ##connection.name##',
            self::FIELDS,
            'notification_connection.html.twig'
        );
    }
}

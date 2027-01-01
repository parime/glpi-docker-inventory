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
use Notification;
use Notification_NotificationTemplate;
use NotificationTarget;
use NotificationTemplate;
use NotificationTemplateTranslation;

/**
 * Création des notifications du plugin : modèle, traduction par défaut, notification active et cibles,
 * une seule fois (un modèle ou une notification modifiés par l'administrateur ne sont jamais
 * réécrits). L'envoi suit le réglage général des notifications de GLPI.
 */
final class NotificationSeeder
{
    /**
     * @param class-string<\CommonDBTM> $itemtype
     * @param callable(): array<string, string> $content Sujet et contenus du modèle, calculés si besoin.
     * @param list<array{type: int, items_id: int}> $targets
     */
    public static function install(
        string $itemtype,
        string $event,
        string $name,
        callable $content,
        array $targets
    ): void {
        $template = new NotificationTemplate();
        if ($template->getFromDBByCrit(['itemtype' => $itemtype, 'name' => $name])) {
            $templateId = (int) $template->getID();
        } else {
            $templateId = (int) $template->add(['name' => $name, 'itemtype' => $itemtype]);
            if ($templateId <= 0) {
                return;
            }
            (new NotificationTemplateTranslation())->add(['notificationtemplates_id' => $templateId] + $content());
        }

        $notification = new Notification();
        if ($notification->getFromDBByCrit(['itemtype' => $itemtype, 'event' => $event])) {
            return;
        }
        $notificationId = (int) $notification->add([
            'name'         => $name,
            'entities_id'  => 0,
            'is_recursive' => 1,
            'is_active'    => 1,
            'itemtype'     => $itemtype,
            'event'        => $event,
        ]);
        if ($notificationId <= 0) {
            return;
        }
        (new Notification_NotificationTemplate())->add([
            'notifications_id'         => $notificationId,
            'notificationtemplates_id' => $templateId,
            'mode'                     => Notification_NotificationTemplate::MODE_MAIL,
        ]);
        foreach ($targets as $target) {
            (new NotificationTarget())->add(['notifications_id' => $notificationId] + $target);
        }
    }

    /**
     * Sujet et contenus d'un modèle. Libellés et conduite à tenir sont des balises, traduites à l'envoi dans
     * la langue de chaque destinataire : le modèle ne dépend pas de la langue de l'installation.
     *
     * @param string       $tag      Début des balises (##<tag>.action##).
     * @param list<string> $fields   Balises affichées avec leur libellé, dans cet ordre.
     * @param string       $template Gabarit HTML, dans templates/.
     *
     * @return array{language: string, subject: string, content_text: string, content_html: string}
     */
    public static function content(string $tag, string $subject, array $fields, string $template): array
    {
        $text = ["##$tag.action##", ''];
        foreach ($fields as $field) {
            $text[] = "##lang.$tag.$field## : ##$tag.$field##";
        }

        return [
            'language'     => '',
            'subject'      => $subject,
            'content_text' => implode("\n", array_merge($text, ['', "##$tag.advice##", "##$tag.url##"])),
            // Gabarit lu comme une chaîne : pendant l'installation, l'espace Twig @dockerinventory
            // n'est pas encore monté (GLPI ne le monte que pour les plugins actifs).
            'content_html' => TemplateRenderer::getInstance()->renderFromStringTemplate(
                (string) file_get_contents(dirname(__DIR__, 2) . '/templates/' . $template),
                ['fields' => $fields]
            ),
        ];
    }

    /**
     * Cibles : profils qui modifient la configuration de GLPI (ceux qui reçoivent les droits du plugin).
     *
     * @return list<array{type: int, items_id: int}>
     */
    public static function administrators(): array
    {
        global $DB;

        $targets = [];
        foreach ($DB->request(['FROM' => 'glpi_profilerights', 'WHERE' => ['name' => 'config']]) as $row) {
            if (((int) $row['rights'] & UPDATE) === UPDATE) {
                $targets[] = ['type' => Notification::PROFILE_TYPE, 'items_id' => (int) $row['profiles_id']];
            }
        }

        return $targets;
    }

    /**
     * Notifications et modèles d'un type, avec leurs liens, cibles et traductions (cleanDBonPurge()).
     *
     * @param class-string<\CommonDBTM> $itemtype
     */
    public static function uninstall(string $itemtype): void
    {
        global $DB;

        foreach ([new Notification(), new NotificationTemplate()] as $item) {
            foreach (
                $DB->request([
                    'SELECT' => 'id', 'FROM' => $item::getTable(), 'WHERE' => ['itemtype' => $itemtype],
                ]) as $row
            ) {
                $item->delete(['id' => (int) $row['id']], true);
            }
        }
    }
}

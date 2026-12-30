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
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\Digest\DigestRules;

/**
 * Récapitulatif périodique (#86) : modèle et notification créés une seule fois, adressée aux profils
 * qui administrent la configuration de GLPI. La notification est active, mais rien ne part tant que
 * le récapitulatif n'est pas activé dans la configuration du plugin.
 */
final class DigestNotification
{
    public const NAME = 'Docker Inventory - Periodic digest';

    /** Préfixe des boucles du modèle : ##FOREACHdigest_vulnerabilities##, etc. */
    public const LOOP = 'digest_';

    public static function install(): void
    {
        NotificationSeeder::install(
            Digest::class,
            Digest::EVENT_DIGEST,
            self::NAME,
            self::content(...),
            NotificationSeeder::administrators()
        );
    }

    public static function uninstall(): void
    {
        NotificationSeeder::uninstall(Digest::class);
    }

    /**
     * Sujet et contenus du modèle ; les libellés sont des balises, traduites à l'envoi dans la langue
     * de chaque destinataire. Une rubrique sans nouveauté n'apparaît pas.
     *
     * @return array{language: string, subject: string, content_text: string, content_html: string}
     */
    public static function content(): array
    {
        $text = "##digest.action## : ##digest.entity##\n##digest.since##\n";
        foreach (DigestRules::SECTIONS as $section) {
            $tag = 'digest.' . $section;
            $loop = self::LOOP . $section;
            $text .= "##IF{$tag}##\n##lang.{$tag}## (##{$tag}##)\n"
                . "##FOREACH{$loop}##- ##line.service####line.stack## ##line.image## : ##line.detail##\n"
                . "##ENDFOREACH{$loop}####{$tag}.more##\n##ENDIF{$tag}##";
        }

        return [
            'language'     => '',
            'subject'      => '##digest.action## : ##digest.entity## (##digest.total##)',
            'content_text' => $text . "\n##lang.digest.url## : ##digest.url##",
            // Gabarit lu comme une chaîne : pendant l'installation, l'espace Twig @dockerinventory
            // n'est pas encore monté (GLPI ne le monte que pour les plugins actifs).
            'content_html' => TemplateRenderer::getInstance()->renderFromStringTemplate(
                (string) file_get_contents(dirname(__DIR__, 2) . '/templates/notification_digest.html.twig'),
                ['sections' => DigestRules::SECTIONS, 'loop_prefix' => self::LOOP]
            ),
        ];
    }
}

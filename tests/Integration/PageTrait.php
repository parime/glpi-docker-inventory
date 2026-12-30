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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

/**
 * Pages du plugin affichées dans un test, avec la session de la ligne de commande.
 */
trait PageTrait
{
    private ?string $trackedSession = null;

    /** @var array<string, mixed> */
    private array $initialProfile = [];

    /**
     * GLPI 12 n'accepte une session (Session::checkValidSessionId()) que si elle figure dans
     * glpi_users_sessions, ce qu'il ne fait pas pour la ligne de commande hors environnement de test :
     * la session du test y est enregistrée comme le ferait une connexion web. Sans effet sur GLPI 11.
     * Un refus reste un refus : seule l'expiration de session, sans rapport avec les droits, est évitée.
     */
    private function trackSession(): void
    {
        global $DB;

        $uid = $_SESSION['login_session_uid'] ?? null;
        if (
            is_string($uid) && $DB->tableExists('glpi_users_sessions')
            && countElementsInTable('glpi_users_sessions', ['login_session_uid' => $uid]) === 0
        ) {
            $DB->insert('glpi_users_sessions', [
                'users_id'          => (int) \Session::getLoginUserID(),
                'login_session_uid' => $uid,
                'session_file'      => 'sess_' . session_id(),
                'ip_address'        => '::1',
                'user_agent'        => 'PHPUnit',
                'auth_type'         => \Auth::DB_GLPI,
                'created_at'        => \Session::getCurrentTime(),
                'last_activity_at'  => \Session::getCurrentTime(),
            ]);
            $this->trackedSession = $uid;
        }
        // Profil rechargé ici s'il a changé en base : sinon, la page le ferait et effacerait les droits du test.
        \Session::checkValidSessionId();
        $this->initialProfile = $_SESSION['glpiactiveprofile'];
    }

    private function untrackSession(): void
    {
        global $DB;

        $_SESSION['glpiactiveprofile'] = $this->initialProfile;
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        if ($this->trackedSession !== null) {
            $DB->delete('glpi_users_sessions', ['login_session_uid' => $this->trackedSession]);
            $this->trackedSession = null;
        }
    }

    /**
     * HTML d'une page de front/.
     *
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function page(string $file, array $get = [], array $post = []): string
    {
        $_GET = $get;
        $_POST = $post;
        $_REQUEST = $get + $post;
        ob_start();
        try {
            (static function (string $path): void {
                include $path;
            })(dirname(__DIR__, 2) . '/front/' . $file);
        } finally {
            $output = (string) ob_get_clean();
            $_GET = $_POST = $_REQUEST = [];
        }

        return $output;
    }

    /**
     * Sortie d'un affichage direct (onglet).
     */
    private static function rendered(callable $display): string
    {
        ob_start();
        try {
            $display();
        } finally {
            $output = (string) ob_get_clean();
        }

        return $output;
    }
}

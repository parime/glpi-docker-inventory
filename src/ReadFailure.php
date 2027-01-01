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

namespace GlpiPlugin\Dockerinventory;

use NotificationEvent;
use Profile_User;

/**
 * Lecture d'une connexion en échec : l'état de chaque lecture passe par save(), qui prévient les
 * administrateurs au premier échec. Une panne qui dure ne prévient qu'une fois ; une lecture réussie, même en
 * partie, y met fin, et l'échec suivant prévient de nouveau.
 */
final class ReadFailure
{
    /** Événement de notification (NotificationTargetConnection). */
    public const EVENT = 'read_failed';

    /** États tenus par une connexion : lecture (ou vérification des registres), et lecture de Harbor. */
    private const STATUSES = ['last_import_status', 'last_scan_status'];

    /**
     * Enregistre l'état d'une lecture, puis prévient si la connexion vient de tomber en panne.
     *
     * @param array<string, mixed> $values Colonnes de la connexion.
     */
    public static function save(int $connectionId, array $values): void
    {
        global $DB;

        $before = self::isFailing($connectionId);
        $DB->update(Connection::getTable(), $values, ['id' => $connectionId]);
        if ($before || !self::isFailing($connectionId)) {
            return;
        }
        $connection = new Connection();
        // Connexion désactivée : lue à la main seulement, la personne voit le résultat.
        if ($connection->getFromDB($connectionId) && (int) $connection->fields['is_active'] === 1) {
            NotificationEvent::raiseEvent(self::EVENT, $connection);
        }
    }

    private static function isFailing(int $connectionId): bool
    {
        global $DB;

        $rows = $DB->request([
            'SELECT' => self::STATUSES,
            'FROM'   => Connection::getTable(),
            'WHERE'  => ['id' => $connectionId],
        ]);
        foreach ($rows as $row) {
            return in_array(Connection::STATUS_ERROR, array_map('intval', $row), true);
        }

        return false;
    }

    /**
     * Le compte peut-il voir cette connexion ? Il lui faut, sur un profil valable dans l'entité, le droit
     * « Configuration » en modification, comme pour l'ouvrir. Une adresse sans compte ne reçoit rien.
     */
    public static function canReceive(int $usersId, Connection $connection): bool
    {
        if ($usersId <= 0) {
            return false;
        }
        $entity = max(0, (int) ($connection->fields['entities_id'] ?? 0));
        $profiles = array_map('intval', array_keys(Profile_User::getUserProfiles(
            $usersId,
            getEntitiesRestrictCriteria('glpi_profiles_users', '', $entity, true)
        )));

        return $profiles !== [] && countElementsInTable('glpi_profilerights', [
            'profiles_id' => $profiles,
            'name'        => Connection::RIGHTNAME,
            'rights'      => ['&', UPDATE],
        ]) > 0;
    }
}

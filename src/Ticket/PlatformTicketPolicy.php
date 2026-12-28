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

namespace GlpiPlugin\Dockerinventory\Ticket;

/**
 * Faut-il un ticket « plateforme » pour une connexion (#201), ou un suivi sur celui déjà ouvert ?
 * Fonctions pures. Les constats sont des clés stables (fin de support d'une branche, décalage de
 * version, objet à migrer), sans nom de nœud : un nœud ajouté ou remplacé ne change rien.
 * - un ticket par connexion ; tant qu'il est ouvert, un suivi quand les constats changent ;
 * - ticket résolu, clos ou supprimé : nouveau ticket seulement pour un constat qu'il ne décrivait pas ;
 * - jamais de changement automatique du ticket : seulement des suivis.
 */
final class PlatformTicketPolicy
{
    /**
     * @param list<string> $findings Constats actuels.
     * @param list<string>|null $tracked Constats au dernier ticket ou suivi, null sans ticket.
     * @return string Une action de TicketPolicy.
     */
    public static function decide(array $findings, ?array $tracked, bool $ticketOpen): string
    {
        if ($tracked !== null && $ticketOpen) {
            $same = array_diff($findings, $tracked) === [] && array_diff($tracked, $findings) === [];

            return $same ? TicketPolicy::ACTION_NONE : TicketPolicy::ACTION_FOLLOWUP;
        }
        if ($findings === [] || ($tracked !== null && array_diff($findings, $tracked) === [])) {
            return TicketPolicy::ACTION_NONE;
        }

        return TicketPolicy::ACTION_CREATE;
    }
}

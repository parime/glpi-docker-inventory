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

use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;

/**
 * Tickets « secret en clair » (#200) : faut-il un ticket pour les variables d'environnement
 * signalées sur un service, ou un suivi sur celui déjà ouvert ? Fonctions pures, sans GLPI. Même
 * principe que les tickets de vulnérabilité, dont le seuil sert aussi ici :
 * - la gravité de l'écart est haute : un ticket seulement si le seuil est « haute » ;
 * - un seul ticket par service : tant qu'il est ouvert, un suivi quand la liste des variables change ;
 * - ticket résolu, clos ou supprimé : nouveau ticket seulement pour une variable jamais signalée ;
 * - service jamais analysé, option désactivée ou exception en cours : rien ;
 * - jamais de changement automatique du ticket : seulement des suivis.
 *
 * Seuls les noms des variables sont connus ici, jamais leurs valeurs.
 *
 * @phpstan-import-type Finding from HardeningMapper
 * @phpstan-type EnvSituation array{known: bool, names: list<string>}
 */
final class EnvTicketPolicy
{
    /**
     * Situation d'un service d'après ses écarts enregistrés (null : jamais analysé).
     *
     * @param list<Finding>|null $findings
     * @param bool $excepted Exception justifiée en cours sur cet écart.
     * @return EnvSituation
     */
    public static function situation(?array $findings, bool $excepted): array
    {
        if ($findings === null || $excepted) {
            return ['known' => false, 'names' => []];
        }
        $names = [];
        foreach ($findings as $finding) {
            if ($finding['code'] === HardeningMapper::PLAINTEXT_SECRET) {
                $names = array_column($finding['variables'] ?? [], 'name');
            }
        }

        return ['known' => true, 'names' => $names];
    }

    /**
     * Le seuil des tickets de vulnérabilité (« critique » ou « haute ») est-il atteint ?
     *
     * @param EnvSituation $situation
     */
    public static function reaches(array $situation, string $threshold): bool
    {
        return $situation['names'] !== [] && $threshold === VulnTicketPolicy::THRESHOLD_HIGH;
    }

    /**
     * @param EnvSituation $situation
     * @param list<string>|null $tracked Noms au dernier ticket ou suivi, null si jamais de ticket.
     */
    public static function decide(array $situation, ?array $tracked, bool $ticketOpen, string $threshold): string
    {
        if (!$situation['known']) {
            return TicketPolicy::ACTION_NONE;
        }
        $new = array_diff($situation['names'], $tracked ?? []);
        if ($tracked !== null && $ticketOpen) {
            $changed = $new !== [] || array_diff($tracked, $situation['names']) !== [];

            return $changed ? TicketPolicy::ACTION_FOLLOWUP : TicketPolicy::ACTION_NONE;
        }

        return $new !== [] && self::reaches($situation, $threshold)
            ? TicketPolicy::ACTION_CREATE
            : TicketPolicy::ACTION_NONE;
    }
}

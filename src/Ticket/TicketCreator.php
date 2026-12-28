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

use Session;

/**
 * Création des tickets du plugin (mises à jour, fin de support, vulnérabilités) : mêmes champs de
 * départ, même création comme action du système.
 *
 * Depuis glpi-project/glpi#26375 (GLPI 11.0.x), la création d'un ticket écarte sans bruit les
 * acteurs que l'utilisateur connecté ne peut pas poser (groupe chargé non visible dans l'entité du
 * ticket, demandeur du modèle sans utilisateur connecté...). GLPI ne filtre pas la tâche planifiée
 * lancée par cron.php, mais filtre l'import lancé depuis la page d'une connexion ou le bouton
 * « Exécuter » des actions automatiques (#161). Les acteurs viennent ici des réglages de la connexion
 * et du modèle choisis par l'administrateur : ils s'appliquent de la même façon quel que soit le
 * déclenchement.
 *
 * @phpstan-type TicketService array{entities_id: int, itilcategories_id: int, groups_id: int,
 *     appliances_id: int}
 */
final class TicketCreator
{
    /** Type « Demande » (Ticket::DEMAND_TYPE), sans charger GLPI dans les tests unitaires. */
    public const DEMAND_TYPE = 2;

    /** @var callable(callable(): mixed): mixed */
    private $asSystem;

    /** @var callable(array<string, mixed>): mixed */
    private $add;

    /**
     * @param (callable(callable(): mixed): mixed)|null $asSystem exécute sans contrôle de droits
     *     (Session::callAsSystem() par défaut)
     * @param (callable(array<string, mixed>): mixed)|null $add crée le ticket, renvoie son
     *     identifiant ou false (Ticket::add() par défaut)
     */
    public function __construct(?callable $asSystem = null, ?callable $add = null)
    {
        $this->asSystem = $asSystem ?? [Session::class, 'callAsSystem'];
        $this->add = $add ?? static fn (array $input): mixed => (new \Ticket())->add($input);
    }

    /**
     * Champs du ticket : ceux déjà posés (modèle de ticket, titre, description), puis l'entité, le
     * type (Demande si le modèle n'en impose pas), la catégorie, le groupe chargé et l'application de
     * la stack (analyse d'impact).
     *
     * @param array<string, mixed> $input
     * @param TicketService $service
     * @return array<string, mixed>
     */
    public static function input(array $input, array $service): array
    {
        $input['entities_id'] = $service['entities_id'];
        $input['type'] = (int) ($input['type'] ?? self::DEMAND_TYPE);
        if ($service['itilcategories_id'] > 0) {
            $input['itilcategories_id'] = $service['itilcategories_id'];
        }
        if ($service['groups_id'] > 0) {
            $input['_groups_id_assign'] = $service['groups_id'];
        }
        if ($service['appliances_id'] > 0) {
            $input['items_id'] = ['Appliance' => [$service['appliances_id']]];
        }

        return $input;
    }

    /**
     * Crée le ticket comme action du système ; 0 en cas d'échec.
     *
     * @param array<string, mixed> $input
     */
    public function create(array $input): int
    {
        $add = $this->add;
        $ticketId = ($this->asSystem)(static fn (): mixed => $add($input));

        return is_numeric($ticketId) ? (int) $ticketId : 0;
    }

    /**
     * Ajoute un suivi public, sans réouverture ni recalcul du statut du ticket.
     */
    public function followup(int $ticketId, string $content): bool
    {
        $id = (new \ITILFollowup())->add([
            'itemtype'   => \Ticket::class,
            'items_id'   => $ticketId,
            'content'    => $content,
            'is_private' => 0,
            '_no_reopen'                      => 1,
            '_do_not_compute_status'          => 1,
            '_do_not_compute_takeintoaccount' => 1,
        ]);

        return $id !== false && (int) $id > 0;
    }
}

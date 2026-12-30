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

use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Service;
use Ticket;

/**
 * Affichage du ticket lié dans l'onglet Versions d'un service, selon les droits de GLPI.
 */
trait LinkedTicketAssertions
{
    private function assertLinkedTicketFollowsTheTicketRight(int $serviceId, int $ticketId): void
    {
        global $DB;

        $ticket = new Ticket();
        $this->assertTrue($ticket->getFromDB($ticketId));
        $DB->update(Ticket::getTable(), ['users_id_recipient' => 0], ['id' => $ticketId]);
        $url = Ticket::getFormURLWithID($ticketId);

        $html = $this->versionTab($serviceId);
        $this->assertStringContainsString($url, $html);
        $this->assertStringContainsString((string) $ticket->fields['name'], $html);

        $right = $_SESSION['glpiactiveprofile']['ticket'];
        $_SESSION['glpiactiveprofile']['ticket'] = Ticket::READMY;
        try {
            $html = $this->versionTab($serviceId);
        } finally {
            $_SESSION['glpiactiveprofile']['ticket'] = $right;
        }
        $this->assertNotSame('', $html);
        $this->assertStringNotContainsString($url, $html);
        $this->assertStringNotContainsString((string) $ticket->fields['name'], $html);
    }

    private function versionTab(int $serviceId): string
    {
        $service = new Service();
        $this->assertTrue($service->getFromDB($serviceId));
        ob_start();
        try {
            ImageVersion::displayTabContentForItem($service);
        } finally {
            $html = (string) ob_get_clean();
        }

        return html_entity_decode($html, ENT_QUOTES);
    }
}

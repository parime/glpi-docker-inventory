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

use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Service;

// Alertes d'exécution (#202) : créer le ticket proposé pour une alerte, rien d'autre ; aucune page
// affichée. Ce fichier ne reçoit aucune alerte : elles sont lues par la tâche automatique.
Session::checkRight(Service::RIGHTNAME, READ);

if (isset($_POST['create_ticket'])) {
    Session::checkRight(Ticket::$rightname, CREATE);
    $result = RuntimeAlert::createTicket((int) ($_POST['id'] ?? 0));
    Session::addMessageAfterRedirect(htmlescape($result['message']), false, $result['ok'] ? INFO : ERROR);
    Html::back();
}

Html::redirect(RuntimeAlert::getPageURL());

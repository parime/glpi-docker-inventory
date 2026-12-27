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

use GlpiPlugin\Dockerinventory\Install\Backup;
use GlpiPlugin\Dockerinventory\Install\BackupException;
use GlpiPlugin\Dockerinventory\Install\Installer;

/*
 * Sauvegarde des données avant toute migration et avant la désinstallation (composant commun
 * « Sauvegarde » du modèle de plugin, src/Install/Backup.php, #179) : si elle échoue, rien n'est
 * modifié.
 */

function plugin_dockerinventory_install(): bool
{
    // Copie des données avant migration (mise à jour seulement : rien à copier à la première
    // installation). Une copie déjà prise pour cette version, avant une migration en échec, est gardée.
    // Son en-tête porte la version des données (enregistrée ci-dessous à la fin de l'installation)
    // et la version cible.
    $backup = Backup::forPlugin();
    try {
        $backup->beforeMigration();
    } catch (BackupException $e) {
        Session::addMessageAfterRedirect(htmlescape(sprintf(
            __(
                'La sauvegarde avant la mise à jour a échoué, la mise à jour n\'a donc pas été lancée : %s',
                'dockerinventory'
            ),
            $e->getMessage(),
        )), false, ERROR);

        return false;
    }

    if (!(new Installer())->install(new Migration(PLUGIN_DOCKERINVENTORY_VERSION))) {
        return false;
    }

    // Données désormais dans la version du code : la prochaine copie d'avant migration la portera.
    $backup->recordDataVersion();

    return true;
}

function plugin_dockerinventory_uninstall(): bool
{
    // Export complet avant suppression, restaurable par plugins:dockerinventory:backup:restore. Le
    // cœur ignore la valeur renvoyée par cette fonction : en cas d'échec, l'exception interrompt la
    // désinstallation avant toute suppression (le plugin reste installé).
    $backup = Backup::forPlugin();
    try {
        $name = $backup->create(Backup::REASON_UNINSTALL);
    } catch (BackupException $e) {
        $message = sprintf(
            __('La sauvegarde des données a échoué, rien n\'a donc été supprimé : %s', 'dockerinventory'),
            $e->getMessage(),
        );
        Session::addMessageAfterRedirect(htmlescape($message), false, ERROR);
        // Le cœur a déjà retiré les tâches automatiques du plugin avant de l'appeler : elles sont
        // réenregistrées (réglages par défaut), le plugin restant installé.
        Installer::registerCronTasks();

        throw new BackupException($message, 0, $e);
    }
    Session::addMessageAfterRedirect(htmlescape(sprintf(
        __('Données du plugin sauvegardées dans %s avant la désinstallation.', 'dockerinventory'),
        $backup->directory . '/' . $name,
    )), false, INFO);

    $backup->forgetDataVersion();

    return (new Installer())->uninstall();
}

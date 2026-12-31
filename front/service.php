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

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\Menu;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxInventory;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\ServiceScore;
use GlpiPlugin\Dockerinventory\ServiceSizing;
use GlpiPlugin\Dockerinventory\VolumeBackup;

// Liste des services, première sous-page de l'entrée Parc > Inventaire Docker : droit de lecture du
// plugin ; la recherche filtre par entités actives.
Session::checkRight(Service::RIGHTNAME, READ);

Html::header(Service::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_SERVICES);
// Encadré d'aide commun (charte, section 8 ; #39) : texte fixe, rendu après le contrôle de droit.
TemplateRenderer::getInstance()->display('@dockerinventory/_page_help.html.twig', [
    'page'     => 'services',
    'purpose'  => __(
        'Tous les services de conteneurs inventoriés : Swarm, Compose, conteneurs autonomes, Kubernetes et LXC.',
        'dockerinventory'
    ),
    'expected' => __(
        'Recherchez ou filtrez, puis ouvrez un service pour voir son image, sa version et son état.',
        'dockerinventory'
    ) . ' ' . __('Un service disparu de la source est marqué « retiré », jamais supprimé.', 'dockerinventory'),
]);
TemplateRenderer::getInstance()->display('@dockerinventory/_section_nav.html.twig', [
    'tabs' => Menu::tabs(Menu::TAB_SERVICES),
]);
// Aucune connexion : la liste est vide, on dit quoi faire avant tout le reste.
$sources = Connection::sourceRows();
if ($sources === []) {
    TemplateRenderer::getInstance()->display('@dockerinventory/_no_source.html.twig');
}
// Dernière lecture en échec : dit avant les données, qui peuvent être anciennes.
TemplateRenderer::getInstance()->display('@dockerinventory/_failed_sources.html.twig', [
    'failures' => Connection::failures($sources),
    'form_url' => Connection::canView() ? Connection::getFormURL() : '',
]);
// Filtre « sans sauvegarde » (#78) : services actifs dont un volume n'a pas de sauvegarde déclarée.
TemplateRenderer::getInstance()->display('@dockerinventory/_backup_filter.html.twig', [
    'backups'  => VolumeBackup::overview(),
    'list_url' => VolumeBackup::unbackedSearchURL(),
]);
// Conteneurs LXC de Proxmox VE (#82), et ceux qu'aucun ordinateur de GLPI ne représente.
TemplateRenderer::getInstance()->display('@dockerinventory/_lxc_summary.html.twig', [
    'lxc' => ProxmoxInventory::overview(),
]);
// Dérive (#87) : services qui ne correspondent plus au fichier de leur stack, services déclarés absents.
TemplateRenderer::getInstance()->display('@dockerinventory/_drift_summary.html.twig', [
    'drift' => ServiceDrift::overview(),
]);
// Dimensionnement (#93) : réservations comparées à la consommation, si une connexion la mesure.
TemplateRenderer::getInstance()->display('@dockerinventory/_sizing_summary.html.twig', [
    'sizing'       => ServiceSizing::overview(),
    'settings_url' => Session::haveRight(Connection::RIGHTNAME, UPDATE) ? ConfigPage::url(ConfigPage::TAB_SIZING) : '',
]);
// Score de santé (#83) : nombre de services par note, et les moins bien notés.
TemplateRenderer::getInstance()->display('@dockerinventory/_score_summary.html.twig', [
    'summary'      => ServiceScore::overview(),
    'settings_url' => Session::haveRight(Connection::RIGHTNAME, UPDATE) ? ConfigPage::url(ConfigPage::TAB_SCORE) : '',
]);
Search::show(Service::class);
// Bloc « Sources » sous la liste (#118) : état de chaque connexion et « Lire maintenant » (avant sur la fiche de
// la connexion, dans la configuration). Les registres Harbor y sont vérifiés (versions des images).
TemplateRenderer::getInstance()->display('@dockerinventory/_sources.html.twig', [
    'sources'  => $sources,
    'title'    => __('Sources', 'dockerinventory'),
    'help'     => __(
        'Plateformes lues par le plugin, sans rien y modifier, par les tâches automatiques ou sur clic.',
        'dockerinventory'
    ),
    'read_url' => ManualRead::formURL(),
    'can_run'  => ManualRead::canRun(),
    'form_url' => Connection::canView() ? Connection::getFormURL() : '',
]);
Html::footer();

/*!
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

/*
 * Actions des écrans du plugin et de ses onglets sur les fiches de GLPI :
 * - data-dockerinventory-confirm (formulaire ou bouton) : question posée avant une suppression ; avec
 *   data-dockerinventory-confirm-checked (sélecteur), seulement si une case correspondante est cochée ;
 * - bloc replié : ouvert quand un lien y mène ou quand un de ses champs est refusé à l'envoi.
 */
(function () {
    'use strict';

    const question = function (form, button) {
        const holder = button !== null && button.dataset.dockerinventoryConfirm !== undefined ? button : form;
        const text = holder.dataset.dockerinventoryConfirm;
        const checked = holder.dataset.dockerinventoryConfirmChecked;
        if (text === undefined || (checked !== undefined && form.querySelector(checked + ':checked') === null)) {
            return '';
        }
        return text;
    };
    const openAround = function (node) {
        for (let block = node.closest('details'); block !== null; block = block.parentElement.closest('details')) {
            block.open = true;
        }
    };
    const openTarget = function (hash) {
        const target = hash.length > 1 ? document.getElementById(hash.slice(1)) : null;
        if (target !== null && target.id.indexOf('dockerinventory-') === 0) {
            openAround(target);
        }
    };

    // Avant les autres écouteurs, qui désactivent le bouton d'un formulaire envoyé.
    document.addEventListener('submit', function (event) {
        const text = question(event.target, event.submitter || null);
        if (text !== '' && !window.confirm(text)) {
            event.preventDefault();
            event.stopImmediatePropagation();
        }
    }, true);
    document.addEventListener('click', function (event) {
        const link = event.target.closest('a[href^="#dockerinventory-"]');
        if (link !== null) {
            openTarget(link.getAttribute('href'));
        }
    });
    document.addEventListener('invalid', function (event) {
        if (event.target.closest('details[id^="dockerinventory-"]') !== null) {
            openAround(event.target);
        }
    }, true);
    document.addEventListener('DOMContentLoaded', function () {
        openTarget(window.location.hash);
    });
}());

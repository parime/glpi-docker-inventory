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
 * Accessibilité : compléments communs aux écrans du plugin et à ses onglets sur les fiches de GLPI, repris
 * du script de FinOps. Rien n'est touché ailleurs dans GLPI.
 * - titre de page (h1) quand GLPI n'en pose pas, titres annoncés sans saut de niveau (WCAG 1.3.1) ;
 * - en-têtes de tableau : scope (WCAG 1.3.1) ;
 * - icônes : masquées quand elles décorent un texte, nommées quand elles portent seules un sens (1.1.1) ;
 * - texte d'aide relié au champ, ou au groupe de champs, qui le précède ; champ de date nommé (1.3.1, 4.1.2) ;
 * - champ refusé à l'envoi : aria-invalid et message écrit dessous, relié au champ (3.3.1) ;
 * - tableau ou commande qui défile : atteint au clavier, avec un nom (2.1.1) ;
 * - infobulle : atteinte et affichée au clavier, suit le défilement, fermée par Échap (1.4.13).
 */
(function () {
    'use strict';

    const pluginPage = window.location.pathname.indexOf('/dockerinventory/front/') !== -1;
    const isOurs = function (node) {
        return node.closest(pluginPage ? 'main#page, .page-body' : '[id^="tab-GlpiPlugin_Dockerinventory_"]') !== null;
    };
    const clean = function (text) {
        return (text || '').replace(/\s+/g, ' ').trim();
    };
    const isShown = function (node) {
        return node.getClientRects().length > 0;
    };
    let nextId = 0;
    const identify = function (node, prefix) {
        if (node.id === '') {
            nextId += 1;
            node.id = 'dockerinventory-' + prefix + '-' + String(nextId);
        }
        return node.id;
    };

    const setPageTitle = function () {
        const main = document.querySelector('main#page, .page-body');
        const added = document.querySelector('h1.dockerinventory-page-title');
        const count = document.querySelectorAll('h1').length;
        if (added !== null && count > 1) {
            added.remove();
        } else if (main !== null && count === 0) {
            const heading = document.createElement('h1');
            heading.className = 'visually-hidden dockerinventory-page-title';
            heading.textContent = document.title.replace(/ - GLPI$/, '');
            main.insertBefore(heading, main.firstChild);
        }
    };
    // Deux titres de même rang gardent le même niveau ; ceux de GLPI, autour d'un onglet, sont seulement lus.
    const setLevels = function () {
        const parents = [];
        document.querySelectorAll('h1, h2, h3, h4, h5, h6').forEach(function (heading) {
            if (!isShown(heading)) {
                return;
            }
            const own = Number(heading.tagName.charAt(1));
            while (parents.length > 0 && parents[parents.length - 1].own >= own) {
                parents.pop();
            }
            const free = parents.length === 0 || !isOurs(heading);
            const level = free ? own : Math.min(own, parents[parents.length - 1].level + 1);
            parents.push({own: own, level: level});
            if (level !== own) {
                heading.setAttribute('aria-level', String(level));
            } else if (isOurs(heading)) {
                heading.removeAttribute('aria-level');
            }
        });
    };

    const setScope = function (cell) {
        const row = cell.parentElement;
        if (row.parentElement !== null && row.parentElement.tagName === 'THEAD') {
            cell.setAttribute('scope', cell.colSpan > 1 ? 'colgroup' : 'col');
        } else if (cell.cellIndex === 0 && row.querySelector('td') !== null) {
            cell.setAttribute('scope', 'row');
        }
    };
    const setIcon = function (icon) {
        const name = clean(icon.getAttribute('title') || icon.getAttribute('data-bs-original-title'));
        if (name === '') {
            icon.setAttribute('aria-hidden', 'true');
        } else {
            icon.setAttribute('role', 'img');
            icon.setAttribute('aria-label', name);
        }
    };

    // Une liste select2 cache le champ d'origine : l'élément qui a le focus reçoit les mêmes attributs.
    const select2Of = function (field) {
        const next = field.nextElementSibling;
        return next !== null && next.classList.contains('select2-container') ? next : null;
    };
    const focusTargets = function (field) {
        const container = select2Of(field);
        const selection = container === null ? null : container.querySelector('.select2-selection');
        return selection === null ? [field] : [field, selection];
    };
    const describe = function (field, id, add) {
        focusTargets(field).forEach(function (node) {
            const ids = clean(node.getAttribute('aria-describedby')).split(' ').filter(function (value) {
                return value !== '' && value !== id;
            });
            if (add) {
                ids.push(id);
            }
            if (ids.length === 0) {
                node.removeAttribute('aria-describedby');
            } else {
                node.setAttribute('aria-describedby', ids.join(' '));
            }
        });
    };
    // « :is() » : l'exclusion de la recherche de Select2 vaut pour toute la liste, pas pour le seul « input ».
    const fieldSelector = ':is(select, textarea, input:not([type="hidden"]):not([type="submit"])'
        + ':not([type="button"])):not(.select2-search__field)';
    const linkHint = function (hint) {
        const before = hint.previousElementSibling;
        let fields = Array.from(hint.parentElement.querySelectorAll(fieldSelector)).filter(function (field) {
            return (field.compareDocumentPosition(hint) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
        });
        // Plusieurs champs dans le bloc : ceux du groupe juste avant (adresse et port), sinon rien n'est deviné.
        if (fields.length > 1) {
            fields = fields.filter(function (field) { return before !== null && before.contains(field); });
        }
        hint.setAttribute('data-dockerinventory-hint', '');
        // Au-delà, c'est une remarque sur tout un formulaire ou un tableau : la répéter à chaque champ gênerait.
        if (fields.length <= 3) {
            fields.forEach(function (field) { describe(field, identify(hint, 'hint'), true); });
        }
    };
    // Champ visible créé par flatpickr : GLPI ne lui donne pas toujours de nom.
    const nameDate = function (input) {
        const field = input.closest('.form-field');
        const label = field === null ? null : field.querySelector('label');
        if (label !== null && input.labels.length === 0) {
            input.setAttribute('aria-label', clean(label.textContent.replace(/\*/g, '')));
        }
    };

    const errors = new WeakMap();
    const setInvalid = function (field, invalid) {
        focusTargets(field).forEach(function (node) {
            if (invalid) {
                node.setAttribute('aria-invalid', 'true');
            } else {
                node.removeAttribute('aria-invalid');
            }
        });
    };
    const clearError = function (field) {
        const message = errors.get(field);
        describe(field, message.id, false);
        message.remove();
        errors.delete(field);
        setInvalid(field, false);
    };
    const showError = function (field) {
        let message = errors.get(field);
        if (message === undefined) {
            message = document.createElement('div');
            message.className = 'dockerinventory-field-error small text-danger mt-1';
            identify(message, 'error');
            // Sous le groupe du champ (unité, bouton), la liste select2 ou l'étiquette d'une case.
            const anchor = field.closest('.input-group, .form-check') || select2Of(field) || field;
            anchor.insertAdjacentElement('afterend', message);
            errors.set(field, message);
            describe(field, message.id, true);
        }
        message.textContent = field.validationMessage;
        setInvalid(field, true);
    };
    const watchErrors = function () {
        // « invalid » ne remonte pas : écouté à la descente.
        document.addEventListener('invalid', function (event) {
            if (event.target instanceof HTMLElement && isShown(event.target) && isOurs(event.target)) {
                showError(event.target);
            }
        }, true);
        const recheck = function (event) {
            const field = event.target;
            if (!errors.has(field)) {
                return;
            }
            // validity ne relance pas l'événement « invalid », au contraire de checkValidity().
            if (field.validity.valid) {
                clearError(field);
            } else {
                showError(field);
            }
        };
        document.addEventListener('input', recheck);
        document.addEventListener('change', recheck);
        // select2 prévient par un événement jQuery, que addEventListener ne reçoit pas.
        if (typeof window.jQuery === 'function') {
            window.jQuery(document).on('change', 'select', recheck);
        }
    };

    const focusable = 'a[href], button:not([disabled]), input:not([type="hidden"]), select, textarea, summary,'
        + ' [tabindex="0"]:not([data-dockerinventory-tip])';
    const nameScroller = function (box) {
        const scrolls = box.scrollWidth > box.clientWidth + 1 && box.clientWidth > 0;
        if (box.hasAttribute('data-dockerinventory-scroller')) {
            if (!scrolls) {
                ['tabindex', 'role', 'aria-label', 'data-dockerinventory-scroller'].forEach(function (name) {
                    box.removeAttribute(name);
                });
            }
            return;
        }
        if (!scrolls || box.hasAttribute('tabindex') || box.querySelector(focusable) !== null) {
            return;
        }
        const card = box.closest('.card');
        const name = [card === null ? null : card.querySelector('.card-title'), document.querySelector('h1')]
            .map(function (node) { return node === null ? '' : clean(node.textContent); })
            .find(function (text) { return text !== ''; });
        box.setAttribute('data-dockerinventory-scroller', '');
        box.setAttribute('tabindex', '0');
        if (name !== undefined) {
            box.setAttribute('role', 'region');
            box.setAttribute('aria-label', name);
        }
    };

    const tipOf = function (node) {
        // Bootstrap déplace « title » quand il prend l'infobulle en charge.
        const help = clean(node.getAttribute('title') || node.getAttribute('data-bs-original-title'));
        return help === clean(node.textContent) ? '' : help;
    };
    // Badge, texte ou icône expliqués par une infobulle : un arrêt au clavier par explication.
    const setTips = function () {
        const known = new Set();
        const selector = ':is(span, i, small, code, th, td, div)';
        document.querySelectorAll(selector + '[title], ' + selector + '[data-bs-original-title]').forEach(function (node) {
            const key = clean(node.textContent) + '\n' + tipOf(node);
            if (tipOf(node) === '' || !isOurs(node) || !isShown(node) || known.has(key)
                || node.closest('a, button, label, summary, .select2-container, .flatpickr-calendar') !== null) {
                return;
            }
            known.add(key);
            // Icône seule à porter l'explication : nommée, et plus masquée puisqu'elle prend le focus.
            if (node.tagName === 'I') {
                node.removeAttribute('aria-hidden');
                node.setAttribute('role', 'img');
                node.setAttribute('aria-label', tipOf(node));
            }
            node.setAttribute('tabindex', '0');
            node.setAttribute('data-dockerinventory-tip', '');
        });
    };
    const watchTips = function () {
        const bubble = document.createElement('div');
        bubble.className = 'dockerinventory-tip';
        bubble.setAttribute('aria-hidden', 'true');
        bubble.hidden = true;
        document.body.appendChild(bubble);
        let shownFor = null;
        const hide = function () {
            shownFor = null;
            bubble.hidden = true;
        };
        const place = function () {
            if (shownFor === null) {
                return;
            }
            const box = shownFor.getBoundingClientRect();
            const below = box.bottom + 6 + bubble.offsetHeight <= window.innerHeight;
            const left = Math.min(box.left, document.documentElement.clientWidth - bubble.offsetWidth - 8);
            bubble.style.left = String(Math.max(8, left)) + 'px';
            bubble.style.top = String(below ? box.bottom + 6 : Math.max(8, box.top - bubble.offsetHeight - 6)) + 'px';
        };
        // Infobulle que Bootstrap ouvre déjà au focus ; GLPI règle la plupart des siennes sur le seul survol.
        const openedByBootstrap = function (node) {
            const library = window.bootstrap;
            const tooltip = library && library.Tooltip ? library.Tooltip.getInstance(node) : null;
            return Boolean(tooltip) && String(tooltip._config.trigger).includes('focus');
        };
        document.addEventListener('focusin', function (event) {
            const node = event.target;
            // Boutons et liens compris.
            if (!node.matches(':is(a, button, [data-dockerinventory-tip]):focus-visible') || !isOurs(node)
                || tipOf(node) === '' || openedByBootstrap(node)) {
                hide();
                return;
            }
            shownFor = node;
            bubble.textContent = tipOf(node);
            bubble.hidden = false;
            place();
        });
        document.addEventListener('focusout', hide);
        // La touche Tab fait défiler la page jusqu'à l'élément : la bulle le suit.
        document.addEventListener('scroll', place, true);
        document.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') {
                hide();
            }
        });
    };

    const complete = function () {
        const each = function (selector, action) {
            document.querySelectorAll(selector).forEach(function (node) {
                if (isOurs(node)) {
                    action(node);
                }
            });
        };
        if (pluginPage) {
            setPageTitle();
        }
        setLevels();
        each('th:not([scope]):not([role])', setScope);
        each('i.ti:not([aria-hidden]):not([aria-label]):not([role])', setIcon);
        each('.form-hint:not([data-dockerinventory-hint]), .form-text:not([data-dockerinventory-hint])', linkHint);
        each('.flatpickr input:not([type="hidden"]):not([aria-label])', nameDate);
        each('.table-responsive, pre', nameScroller);
        setTips();
    };
    const start = function () {
        let timer = null;
        const later = function () {
            window.clearTimeout(timer);
            timer = window.setTimeout(complete, 200);
        };
        watchErrors();
        watchTips();
        complete();
        new MutationObserver(later).observe(document.body, {subtree: true, childList: true});
        // Largeur changée, onglet ou bloc ouvert : d'autres cadres défilent, d'autres textes sont visibles.
        window.addEventListener('resize', later);
        document.addEventListener('shown.bs.tab', later);
        document.addEventListener('shown.bs.collapse', later);
        document.addEventListener('toggle', later, true);
    };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();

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
use GlpiPlugin\Dockerinventory\Certificate;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\Digest\DigestSettings;
use GlpiPlugin\Dockerinventory\Drift\EnvironmentRules;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\FormDraft;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleClient;
use GlpiPlugin\Dockerinventory\Lifecycle\ProductMap;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\Menu;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\ServiceScore;
use GlpiPlugin\Dockerinventory\ServiceSizing;
use GlpiPlugin\Dockerinventory\SetupWizard;
use GlpiPlugin\Dockerinventory\Sizing\SizingSettings;
use GlpiPlugin\Dockerinventory\Sizing\UsageStore;

// Page de configuration du plugin (Configuration > Plugins > Inventaire Docker) : le seul endroit où
// le plugin se règle (charte commune, section 9 ; #35). Onglets : connexions (Portainer, Kubernetes,
// WUD, Harbor), registres maîtrisés, fin de support des images, exploitation connue, certificats et
// assistant de première configuration (#180). Droit de configuration de GLPI.
Session::checkRight(Connection::RIGHTNAME, UPDATE);

if (($legacy = ManualRead::legacy($_POST, $_FILES)) !== null) {
    // Anciens boutons « Mettre à jour maintenant » et « Télécharger maintenant », import hors ligne
    // des catalogues (jusqu'à la version 0.16.0) : la lecture est faite, puis l'utilisateur va à
    // l'écran d'usage qui la propose désormais (#118). La configuration ne garde que les réglages.
    Html::redirect($legacy);
} elseif (isset($_POST['setup_wizard_action'])) {
    // Assistant de configuration (#180) : « Passer », « Ne plus passer », « Terminer », « Rouvrir ».
    // Jeton CSRF vérifié par GLPI (csrf_compliant) ; action et étape validées par handle(), qui ne
    // touche qu'à l'état de l'assistant, jamais à un réglage.
    $action = (string) $_POST['setup_wizard_action'];
    try {
        SetupWizard::forPlugin()->handle($action, (string) ($_POST['step'] ?? ''));
    } catch (InvalidArgumentException) {
        Session::addMessageAfterRedirect(htmlescape(__('Action inconnue.', 'dockerinventory')), false, ERROR);
    }
    // « Passer l'assistant » et « Terminer » : retour à la page de configuration, dont l'encadré de
    // l'assistant permet de le rouvrir.
    Html::redirect(ConfigPage::url($action === 'finish' ? ConfigPage::TAB_CONNECTIONS : ConfigPage::TAB_SETUP));
} elseif (isset($_POST['save_version_check'])) {
    // Encadré « Version du plugin » (#121) : vérification sur GitHub activée ou non.
    ConfigPage::saveVersionCheck(!empty($_POST['version_check']));
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url());
} elseif (isset($_POST['save_managed_registries'])) {
    $hosts = HarborSettings::save((string) ($_POST['managed_registries'] ?? ''));
    Session::addMessageAfterRedirect(htmlescape(sprintf(
        __('Registres maîtrisés enregistrés : %s', 'dockerinventory'),
        $hosts === [] ? __('ceux des connexions Harbor', 'dockerinventory') : implode(', ', $hosts)
    )), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_REGISTRIES));
} elseif (isset($_POST['save_exploits'])) {
    // Exploitation connue (#84) : EPSS retenu ou non, seuil « EPSS élevé ».
    ExploitSignal::saveSettings(
        !empty($_POST['epss_enabled']),
        (int) ($_POST['epss_threshold'] ?? ExploitSignal::DEFAULT_THRESHOLD)
    );
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_EXPLOITS));
} elseif (isset($_POST['save_combinations'])) {
    // Combinaisons à risque (#85) : exposition prise en compte (Internet seulement, ou aussi l'hôte).
    RiskCombination::saveScopeSetting((string) ($_POST['combination_scope'] ?? ''));
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_EXPLOITS));
} elseif (isset($_POST['save_certificates'])) {
    // Certificats TLS des routes d'entrée (#78) : délai d'alerte avant l'expiration.
    Certificate::saveWarningDays((int) ($_POST['warning_days'] ?? Certificate::DEFAULT_WARNING_DAYS));
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_CERTIFICATES));
} elseif (isset($_POST['save_score'])) {
    // Score de santé (#83) : poids, seuils et part minimale ; valeurs incohérentes refusées en bloc.
    if (ScoreSettings::save($_POST)) {
        Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    } else {
        FormDraft::keep(ConfigPage::TAB_SCORE, $_POST);
        Session::addMessageAfterRedirect(htmlescape(__(
            'Réglages non enregistrés : nombres entiers de 0 à 100, au moins un poids, seuils décroissants de A à E.',
            'dockerinventory'
        )), false, ERROR);
    }
    Html::redirect(ConfigPage::url(ConfigPage::TAB_SCORE));
} elseif (isset($_POST['reset_score'])) {
    ScoreSettings::restoreDefaults();
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_SCORE));
} elseif (isset($_POST['save_sizing'])) {
    // Dimensionnement (#93) : seuils ; les verdicts sont recalculés aussitôt sur l'historique gardé.
    if (SizingSettings::save($_POST)) {
        ServiceSizing::refresh();
        Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    } else {
        Session::addMessageAfterRedirect(htmlescape(__(
            'Réglages non enregistrés : nombres entiers, dans les bornes indiquées.',
            'dockerinventory'
        )), false, ERROR);
    }
    Html::redirect(ConfigPage::url(ConfigPage::TAB_SIZING));
} elseif (isset($_POST['save_licenses'])) {
    // Licences à surveiller (#77) : une par ligne ; une ligne refusée refuse le tout.
    if (LicenseSettings::save((string) ($_POST['watched_licenses'] ?? ''))) {
        Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    } else {
        FormDraft::keep(ConfigPage::TAB_LICENSES, $_POST);
        $refused = LicenseSettings::refusedLine((string) $_POST['watched_licenses']);
        Session::addMessageAfterRedirect(htmlescape($refused !== '' ? sprintf(
            __(
                'Réglages non enregistrés. Ligne refusée : « %1$s » (%2$d caractères au plus, dont une lettre).',
                'dockerinventory'
            ),
            $refused,
            LicenseSettings::MAX_LENGTH
        ) : sprintf(
            __(
                'Réglages non enregistrés : %1$d lignes au plus, de %2$d caractères au plus.',
                'dockerinventory'
            ),
            LicenseSettings::MAX_PATTERNS,
            LicenseSettings::MAX_LENGTH
        )), false, ERROR);
    }
    Html::redirect(ConfigPage::url(ConfigPage::TAB_LICENSES));
} elseif (isset($_POST['save_environments'])) {
    // Environnements (#87) : règles et étiquettes Docker lues ; une règle mal écrite refuse le tout.
    if (
        EnvironmentRules::save(
            (string) ($_POST['environment_rules'] ?? ''),
            (string) ($_POST['environment_labels'] ?? '')
        )
    ) {
        Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    } else {
        FormDraft::keep(ConfigPage::TAB_ENVIRONMENTS, $_POST);
        $refused = EnvironmentRules::refusedLine((string) ($_POST['environment_rules'] ?? ''));
        Session::addMessageAfterRedirect(htmlescape(($refused !== '' ? sprintf(
            __('Ligne refusée : « %s ».', 'dockerinventory'),
            $refused
        ) . ' ' : '') . __(
            'Réglages non enregistrés : une règle par ligne, sous la forme « *-prod = Production ».',
            'dockerinventory'
        )), false, ERROR);
    }
    Html::redirect(ConfigPage::url(ConfigPage::TAB_ENVIRONMENTS));
} elseif (isset($_POST['save_digest'])) {
    // Récapitulatif périodique (#86) : refusé s'il est activé sans aucune rubrique.
    if (
        DigestSettings::save(
            !empty($_POST['digest_enabled']),
            (string) ($_POST['digest_period'] ?? ''),
            is_array($_POST['digest_sections'] ?? null) ? $_POST['digest_sections'] : []
        )
    ) {
        Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    } else {
        FormDraft::keep(ConfigPage::TAB_DIGEST, $_POST);
        Session::addMessageAfterRedirect(htmlescape(__(
            'Réglages non enregistrés : choisissez au moins une rubrique.',
            'dockerinventory'
        )), false, ERROR);
    }
    Html::redirect(ConfigPage::url(ConfigPage::TAB_DIGEST));
} elseif (isset($_POST['save_severities'])) {
    // Écarts de namespace Kubernetes (#199) : gravité de chacun.
    Hardening::saveSeverities(is_array($_POST['severity'] ?? null) ? $_POST['severity'] : []);
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(ConfigPage::url(ConfigPage::TAB_SEVERITIES));
} elseif (isset($_POST['save_settings'])) {
    Settings::save(
        !empty($_POST['enabled']),
        (int) ($_POST['warning_days'] ?? Settings::DEFAULT_WARNING_DAYS),
        // Âge des images (#91) : seuil en jours, 0 pour ne jamais signaler.
        (int) ($_POST['image_max_age'] ?? Settings::DEFAULT_IMAGE_MAX_AGE)
    );
    Session::addMessageAfterRedirect(htmlescape(__('Réglages enregistrés.', 'dockerinventory')), false, INFO);
    Html::redirect(LifecycleProduct::getPageURL());
} elseif (isset($_POST['save_mappings'])) {
    $mapping = new LifecycleProduct();
    $rows = is_array($_POST['rows'] ?? null) ? $_POST['rows'] : [];
    $failed = false;
    foreach ($rows as $id => $row) {
        if (!is_array($row) || !$mapping->getFromDB((int) $id)) {
            continue;
        }
        if (!empty($row['delete'])) {
            $mapping->delete(['id' => (int) $id], true);
            continue;
        }
        $image = trim((string) ($row['image'] ?? ''));
        $product = trim((string) ($row['product'] ?? ''));
        if ($image !== $mapping->fields['image'] || $product !== $mapping->fields['product']) {
            $values = ['id' => (int) $id, 'image' => $image, 'product' => $product, 'is_default' => 0];
            $failed = !$mapping->update($values) || $failed;
        }
    }
    $newImage = trim((string) ($_POST['new_image'] ?? ''));
    $newProduct = trim((string) ($_POST['new_product'] ?? ''));
    $keep = '';
    if ($newImage !== '' || $newProduct !== '') {
        if ((new LifecycleProduct())->add(['image' => $newImage, 'product' => $newProduct]) === false) {
            $failed = true;
            // Nouvelle ligne refusée : l'image et le produit saisis restent dans le formulaire.
            $keep = $newImage;
            FormDraft::keep(ConfigPage::TAB_LIFECYCLE, $_POST);
        }
    }
    if (!$failed) {
        Session::addMessageAfterRedirect(
            htmlescape(__('Correspondances enregistrées.', 'dockerinventory')),
            false,
            INFO
        );
    }
    Html::redirect(LifecycleProduct::getPageURL(true, $keep !== '' ? ['add' => $keep] : []));
}

// Assistant de configuration (#180) : à la première visite de la page (sans paramètre), il s'ouvre
// tant qu'une étape reste à faire, une fois par session, jamais après « Passer l'assistant » ou
// « Terminer ».
if ($_GET === [] && SetupWizard::forPlugin()->shouldOpenAutomatically($_SESSION)) {
    Html::redirect(ConfigPage::url(ConfigPage::TAB_SETUP));
}

$tab = ConfigPage::tab((string) ($_GET['tab'] ?? ''));
$renderer = TemplateRenderer::getInstance();
$tabs = ConfigPage::tabs($tab);
// Titre du navigateur propre à chaque onglet (WCAG 2.4.2).
$current = $tab === ConfigPage::TAB_SETUP
    ? __('Assistant de configuration', 'dockerinventory')
    : (array_column(array_filter($tabs, static fn (array $item): bool => $item['active']), 'label')[0] ?? __('Setup'));
Html::header(sprintf('%s - %s', $current, Menu::getTypeName()), '', 'config', 'plugin');
$navTitle = sprintf('%s : %s', Menu::getTypeName(), __('Setup'));
// Encadré de l'assistant : toujours dans le premier onglet, après l'encadré de version ; dans les
// autres onglets seulement quand la page est ouverte depuis une étape (bouton de retour).
$fromWizard = isset($_GET['wizard']);
$setupWizard = $tab === ConfigPage::TAB_CONNECTIONS || $fromWizard
    ? ConfigPage::setupWizardSummary($fromWizard)
    : null;

if ($tab === ConfigPage::TAB_SETUP) {
    $wizard = SetupWizard::forPlugin();
    // Assistant vu dans cette session : la page de configuration ne l'ouvre plus seule.
    $_SESSION[SetupWizard::SESSION_OPENED] = true;
    $steps = $wizard->steps();
    $renderer->display('@dockerinventory/setup.html.twig', [
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'steps'     => $steps,
        'progress'  => $wizard->progress($steps),
        'finished'  => $wizard->isFinished(),
        'page_url'  => ConfigPage::url(ConfigPage::TAB_SETUP),
    ]);
} elseif ($tab === ConfigPage::TAB_CONNECTIONS) {
    $sources = Connection::sourceRows();
    $renderer->display('@dockerinventory/config_connections.html.twig', [
        'failures'  => Connection::failures($sources),
        'is_empty'  => $sources === [],
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'add_url'   => Connection::getFormURL(),
        'severities_url' => ConfigPage::url(ConfigPage::TAB_SEVERITIES),
        'score_url'      => ConfigPage::url(ConfigPage::TAB_SCORE),
        'environments_url' => ConfigPage::url(ConfigPage::TAB_ENVIRONMENTS),
        'sizing_url'     => ConfigPage::url(ConfigPage::TAB_SIZING),
        'licenses_url'   => ConfigPage::url(ConfigPage::TAB_LICENSES),
        'digest_url'     => ConfigPage::url(ConfigPage::TAB_DIGEST),
        // Encadré « Version du plugin » (#121), premier onglet seulement : un seul appel à GitHub.
        'plugin_version' => ConfigPage::pluginVersion(),
        'version_check'  => ConfigPage::versionCheck(),
        'page_url'       => ConfigPage::url(),
    ]);
    Search::show(Connection::class);
} elseif ($tab === ConfigPage::TAB_REGISTRIES) {
    $renderer->display('@dockerinventory/managed_registries.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'         => $tabs,
        'nav_title'    => $navTitle,
        'text'         => HarborSettings::text(),
        // Hôtes des connexions Harbor des entités actives seulement (#48).
        'harbor_hosts' => HarborArtifact::visibleHarborHosts(),
        'page_url'     => ConfigPage::url(ConfigPage::TAB_REGISTRIES),
    ]);
} elseif ($tab === ConfigPage::TAB_SEVERITIES) {
    $renderer->display('@dockerinventory/config_severities.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'         => $tabs,
        'nav_title'    => $navTitle,
        'rows'         => ConfigPage::severityRows(),
        'severities'   => Hardening::severityInfos(),
        'page_url'     => ConfigPage::url(ConfigPage::TAB_SEVERITIES),
    ]);
} elseif ($tab === ConfigPage::TAB_EXPLOITS) {
    $renderer->display('@dockerinventory/exploits.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'settings'  => ExploitSignal::settings(),
        'page_url'  => ConfigPage::url(ConfigPage::TAB_EXPLOITS),
        // Combinaisons à risque (#85) : seul réglage, l'exposition prise en compte.
        'combination_scope'   => RiskCombination::scopeSetting(),
        'combination_choices' => RiskCombination::scopeChoices(),
    ] + ExploitSignal::catalogView());
} elseif ($tab === ConfigPage::TAB_CERTIFICATES) {
    $renderer->display('@dockerinventory/config_certificates.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'settings'  => ConfigPage::certificateSettings(),
        'page_url'  => ConfigPage::url(ConfigPage::TAB_CERTIFICATES),
    ]);
} elseif ($tab === ConfigPage::TAB_SCORE) {
    $renderer->display('@dockerinventory/config_score.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'page_url'  => ConfigPage::url(ConfigPage::TAB_SCORE),
    ] + ServiceScore::settingsView(FormDraft::take(ConfigPage::TAB_SCORE)));
} elseif ($tab === ConfigPage::TAB_SIZING) {
    $renderer->display('@dockerinventory/config_sizing.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'         => $tabs,
        'nav_title'    => $navTitle,
        'page_url'     => ConfigPage::url(ConfigPage::TAB_SIZING),
        'settings'     => SizingSettings::get(),
        'defaults'     => SizingSettings::DEFAULTS,
        'ranges'       => SizingSettings::RANGES,
        'history_days' => UsageStore::HISTORY_DAYS,
    ]);
} elseif ($tab === ConfigPage::TAB_LICENSES) {
    $renderer->display('@dockerinventory/config_licenses.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'         => $tabs,
        'nav_title'    => $navTitle,
        'page_url'     => ConfigPage::url(ConfigPage::TAB_LICENSES),
        'text'         => FormDraft::text(
            FormDraft::take(ConfigPage::TAB_LICENSES),
            'watched_licenses',
            implode("\n", LicenseSettings::get())
        ),
        'defaults'     => implode(', ', LicenseSettings::DEFAULTS),
    ]);
} elseif ($tab === ConfigPage::TAB_ENVIRONMENTS) {
    $renderer->display('@dockerinventory/config_environments.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'page_url'  => ConfigPage::url(ConfigPage::TAB_ENVIRONMENTS),
    ] + ServiceDrift::settingsView(FormDraft::take(ConfigPage::TAB_ENVIRONMENTS)));
} elseif ($tab === ConfigPage::TAB_DIGEST) {
    $renderer->display('@dockerinventory/config_digest.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'      => $tabs,
        'nav_title' => $navTitle,
        'page_url'  => ConfigPage::url(ConfigPage::TAB_DIGEST),
    ] + Digest::settingsView(isset($_GET['preview']), FormDraft::take(ConfigPage::TAB_DIGEST)));
} else {
    $checker = LifecycleChecker::current();
    $map = $checker->map();
    $images = $checker->imagesInUse();
    $cache = $checker->cache();
    $mappings = [];
    foreach ((new LifecycleProduct())->find([], ['image']) as $row) {
        $product = (string) $row['product'];
        $mappings[] = [
            'id'         => (int) $row['id'],
            'image'      => (string) $row['image'],
            'product'    => $product,
            'is_default' => (bool) $row['is_default'],
            'in_use'     => $images[(string) $row['image']] ?? 0,
            'checked'    => $cache[$product]['date_success'] ?? '',
            'error'      => $cache[$product]['error'] ?? '',
        ];
    }
    // Images en service d'abord, puis les autres (ordre alphabétique conservé dans chaque groupe).
    usort(
        $mappings,
        static fn (array $a, array $b): int => [$b['in_use'] > 0, $a['image']] <=> [$a['in_use'] > 0, $b['image']]
    );
    $unmapped = [];
    foreach ($images as $image => $count) {
        if (!isset($map[$image])) {
            $unmapped[] = ['image' => $image, 'count' => $count];
        }
    }
    $renderer->display('@dockerinventory/lifecycle.html.twig', [
        'setup_wizard' => $setupWizard,
        'tabs'         => $tabs,
        'nav_title'    => $navTitle,
        'settings'     => Settings::get(),
        'source_url'   => LifecycleClient::configuredUrl(),
        'is_default_source' => LifecycleClient::configuredUrl() === LifecycleClient::DEFAULT_URL,
        'source'       => $checker->sourceState(),
        'error_labels' => LifecycleProduct::errorLabels(),
        'mappings'     => $mappings,
        'unmapped'     => $unmapped,
        'add_image'    => ProductMap::normalizeImage((string) ($_GET['add'] ?? '')),
        'add_product'  => FormDraft::text(FormDraft::take(ConfigPage::TAB_LIFECYCLE), 'new_product', ''),
        'page_url'     => LifecycleProduct::getPageURL(),
        'max_days'     => Settings::MAX_DAYS,
    ]);
}
Html::footer();

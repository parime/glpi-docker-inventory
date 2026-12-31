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
use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\Benchmark;
use GlpiPlugin\Dockerinventory\Benchmark\BenchmarkParser;
use GlpiPlugin\Dockerinventory\Certificate;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Exploit\ExploitCatalog;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\Helm\HelmInventory;
use GlpiPlugin\Dockerinventory\ImageProvenance;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespaceInventory;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleClient;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\ManualRead;
use GlpiPlugin\Dockerinventory\Menu;
use GlpiPlugin\Dockerinventory\Nuclei\NucleiParser;
use GlpiPlugin\Dockerinventory\NucleiFinding;
use GlpiPlugin\Dockerinventory\NucleiScan;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;
use GlpiPlugin\Dockerinventory\Platform\PlatformRules;
use GlpiPlugin\Dockerinventory\PortainerAccess;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxInventory;
use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Scan\SbomParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportParser;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;

// Sous-pages « Versions des images » (par défaut), « Images Harbor et vulnérabilités »
// (?view=harbor), « Licences des composants » (?view=licenses, #77, rangé sous Analyses importées),
// « Rapports de conformité » (?view=benchmarks, #75, rangé sous Configuration à risque),
// « Analyses importées » (?view=scans, #73), « Fin de support des images »
// (?view=eol), « Exposition » (?view=exposure, #72), « Constats Nuclei » (?view=nuclei,
// #74, rangé sous Exposition), « Configuration à risque » (?view=hardening, #71), « Accès et activité »
// (?view=access, #90) et « Utilisateurs Portainer » (?view=access_portainer, #81, rangé sous Accès et
// activité) de l'entrée Parc > Inventaire Docker : lecture seule, droit de
// lecture du plugin, entités actives.
Session::checkRight(Service::RIGHTNAME, READ);

$hasHarbor = countElementsInTable(Connection::getTable(), ['type' => Connection::TYPE_HARBOR]) > 0;
$view = (string) ($_GET['view'] ?? '');
$activeView = in_array(
    $view,
    [
        Menu::TAB_HARBOR, Menu::TAB_SCANS, Menu::TAB_EOL, Menu::TAB_EXPOSURE, Menu::TAB_HARDENING, Menu::TAB_ACCESS,
        Menu::TAB_ACCESS_PORTAINER, Menu::TAB_BENCHMARKS, Menu::TAB_NUCLEI, Menu::TAB_LICENSES,
        Menu::TAB_RUNTIME,
    ],
    true
) ? $view : Menu::TAB_VERSIONS;
$tabs = [
    'versions_url' => ImageVersion::getOverviewURL(),
    'harbor_url'   => HarborArtifact::getPageURL(),
    'tabs'         => Menu::tabs($activeView),
    // Versions et Fin de support partagent un onglet (#90) : sous-navigation entre les deux.
    'subtabs'      => Menu::subtabs($activeView),
];

if ($view === Menu::TAB_EXPOSURE) {
    // Exposition : tous les services exposés, ou seulement ceux exposés sur Internet, sans flux
    // documenté dans GRC Manager ou qui cumulent une combinaison à risque (#85). Aucune écriture,
    // ni ici ni dans GRC.
    $filter = (string) ($_GET['filter'] ?? '');
    $filters = [Exposure::FILTER_INTERNET, Exposure::FILTER_UNDOCUMENTED, Exposure::FILTER_COMBINATION];
    if (!in_array($filter, $filters, true)) {
        $filter = '';
    }
    $grc = Exposure::grcState();
    if (!$grc['available'] && $filter === Exposure::FILTER_UNDOCUMENTED) {
        $filter = '';
    }
    $data = Exposure::overview($filter);

    Html::header(Exposure::getTypeName(1), '', 'assets', Menu::class, Menu::TAB_EXPOSURE);
    TemplateRenderer::getInstance()->display('@dockerinventory/exposure.html.twig', $tabs + [
        'services'     => $data['services'],
        'counts'       => $data['counts'],
        'filter'       => $filter,
        'internet'     => Exposure::FILTER_INTERNET,
        'undocumented' => Exposure::FILTER_UNDOCUMENTED,
        // Combinaisons à risque (#85) : filtre et alerte.
        'combination'  => Exposure::FILTER_COMBINATION,
        'combinations' => $data['combinations'],
        'infos'        => Exposure::infos(),
        'grc'          => $grc,
        'page_url'     => Exposure::getPageURL(),
        // Routes appliquées par Traefik et lecture sur clic (#118), avant sur la fiche de la connexion.
        'traefik_sources' => Connection::sourceRows([Connection::TYPE_TRAEFIK]),
        'traefik_labels'  => Connection::traefikLabels(),
        'exposure_infos'  => Exposure::infos(),
        'error_labels'    => Connection::errorLabels(),
        'service_url'     => Service::getFormURL(),
        'read_url'        => ManualRead::formURL(),
        'can_run'         => ManualRead::canRun(),
        'form_url'        => Connection::canView() ? Connection::getFormURL() : '',
        // Certificats TLS des routes HTTPS (#78) et lecture sur clic.
        'certificates'    => Certificate::overview(),
        'certificate_action' => ManualRead::ACTION_CERTIFICATES,
        // Constats Nuclei ouverts par service (#74).
        'nuclei_open'     => NucleiFinding::openByService(),
    ]);
    Html::footer();

    return;
}
if ($view === Menu::TAB_SCANS) {
    // Analyses importées (#73) : rapports de Trivy, Grype ou Docker Scout déposés par
    // front/imagescan.form.php, rattachés aux services ; rien n'est lancé sur les plateformes.
    $filter = (string) ($_GET['filter'] ?? '');
    if (!in_array($filter, ImageScan::FILTERS, true)) {
        $filter = '';
    }
    $data = ImageScan::overview($filter);

    Html::header(ImageScan::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_SCANS);
    TemplateRenderer::getInstance()->display('@dockerinventory/image_scans.html.twig', $tabs + [
        'scans'         => $data['scans'],
        'counts'        => $data['counts'],
        'coverage'      => $data['coverage'],
        'filter'        => $filter,
        'critical_high' => ImageScan::FILTER_CRITICAL_HIGH,
        'stale_filter'  => ImageScan::FILTER_STALE,
        'kev_filter'    => ImageScan::FILTER_KEV,
        // Exploitation connue (#84) : date du catalogue, lien vers ses réglages (configuration de GLPI).
        'exploits'      => [
            'loaded'     => ExploitSignal::isLoaded(),
            'date'       => ExploitSignal::state(ExploitCatalog::KIND_KEV)['date'],
            'config_url' => (bool) Session::haveRight(Connection::RIGHTNAME, UPDATE)
                ? ConfigPage::url(ConfigPage::TAB_EXPLOITS) : '',
        ],
        // Catalogues KEV et EPSS (#118) : téléchargement et dépôt hors ligne, avant dans la configuration.
        // Lien vers la tâche automatique (configuration de GLPI) : seulement pour qui peut lire.
        'exploit_catalogs' => [
            'read_url' => ManualRead::formURL(),
            'can_run'  => ManualRead::canRun(),
        ] + (ManualRead::canRun() ? [] : ['cron_url' => '']) + ExploitSignal::catalogView(),
        'stale_days'    => ImageScan::STALE_DAYS,
        'max_mb'        => intdiv(ScanReportParser::MAX_BYTES, 1024 * 1024),
        'page_url'      => ImageScan::getPageURL(),
        'form_url'      => ImageScan::getFormURLForActions(),
        'can_create'    => ImageScan::canCreate(),
        'can_purge'     => ImageScan::canPurge(),
        // Rapports de Trivy Operator lus dans les clusters (#89), sur clic (ManualRead::ACTION_TRIVY).
        'trivy'         => [
            'clusters'    => ImageScan::trivyClusters(),
            'audits'      => ImageScan::auditInfos(),
            'action'      => ManualRead::ACTION_TRIVY,
            'read_url'    => ManualRead::formURL(),
            'can_run'     => ManualRead::canRun(),
            'form_url'    => Connection::canView() ? Connection::getFormURL() : '',
            'config_url'  => Connection::canView() ? ConfigPage::url(ConfigPage::TAB_CONNECTIONS) : '',
        ],
    ]);
    Html::footer();

    return;
}
if ($view === Menu::TAB_LICENSES) {
    // Licences des composants (#77) : SBOM déposés par front/sbom.form.php ou lus dans Harbor. Avec un
    // identifiant (?id=), composants de cette image, filtrés et paginés.
    $id = (int) ($_GET['id'] ?? 0);
    $filter = (string) ($_GET['filter'] ?? '');
    $filter = in_array($filter, ImageSbom::FILTERS, true) ? $filter : '';
    $search = mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 100);
    $detail = $id > 0 ? ImageSbom::detail($id, $filter, $search, (int) ($_GET['page'] ?? 1)) : null;
    if ($id > 0 && $detail === null) {
        // Supprimé ou hors des entités actives : retour à la liste.
        Html::redirect(ImageSbom::getPageURL());
    }
    Html::header(ImageSbom::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_LICENSES);
    TemplateRenderer::getInstance()->display('@dockerinventory/licenses.html.twig', $tabs + [
        'detail'     => $detail,
        'filter'     => $filter,
        'search'     => $search,
        'levels'     => ImageSbom::levelInfos(),
        'max_mb'     => intdiv(SbomParser::MAX_BYTES, 1024 * 1024),
        'page_url'   => ImageSbom::getPageURL(),
        'base_url'   => ImageVersion::getOverviewURL(),
        'view'       => Menu::TAB_LICENSES,
        'form_url'   => ImageSbom::getFormURLForActions(),
        'can_create' => ImageSbom::canCreate(),
        'can_purge'  => ImageSbom::canPurge(),
        'watched'    => LicenseSettings::get(),
        'config_url' => (bool) Session::haveRight(Connection::RIGHTNAME, UPDATE)
            ? ConfigPage::url(ConfigPage::TAB_LICENSES) : '',
    ] + ($detail === null ? ImageSbom::overview($filter) : []));
    Html::footer();

    return;
}
if ($view === Menu::TAB_NUCLEI) {
    // Constats Nuclei (#74) : fichiers déposés par front/nuclei.form.php ; aucun scan n'est lancé.
    $filter = (string) ($_GET['filter'] ?? '');
    if (!in_array($filter, NucleiFinding::FILTERS, true)) {
        $filter = '';
    }
    Html::header(NucleiFinding::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_NUCLEI);
    TemplateRenderer::getInstance()->display(
        '@dockerinventory/nuclei.html.twig',
        $tabs + NucleiFinding::overview($filter) + [
            'filter'         => $filter,
            'scans'          => NucleiScan::visible(),
            'severity_infos' => NucleiFinding::severityInfos(),
            'methods'        => NucleiFinding::methodLabels(),
            'grc'            => NucleiFinding::grcState(),
            'max_mb'         => intdiv(NucleiParser::MAX_BYTES, 1024 * 1024),
            'today'          => substr((string) $_SESSION['glpi_currenttime'], 0, 10),
            'page_url'       => NucleiFinding::getPageURL(),
            'form_url'       => NucleiScan::getFormURLForActions(),
            'can_create'     => NucleiScan::canCreate(),
            'can_purge'      => NucleiScan::canPurge(),
        ]
    );
    Html::footer();

    return;
}
if ($view === Menu::TAB_RUNTIME) {
    // Alertes d'exécution (#202) : dernière lecture de Falcosidekick-UI, rien n'est appelé à l'affichage.
    // Avec un service (?service=), ses alertes seulement.
    $sources = Connection::sourceRows([Connection::TYPE_FALCO]);
    $service = new Service();
    $serviceId = (int) ($_GET['service'] ?? 0);
    $serviceId = $serviceId > 0 && $service->can($serviceId, READ) ? $serviceId : 0;
    Html::header(RuntimeAlert::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_RUNTIME);
    TemplateRenderer::getInstance()->display('@dockerinventory/runtime.html.twig', $tabs + [
        'sources'          => $sources,
        'source_notes'     => RuntimeAlert::sourceNotes($sources),
        'read_url'         => ManualRead::formURL(),
        'can_run'          => ManualRead::canRun(),
        'connection_url'   => Connection::canView() ? Connection::getFormURL() : '',
        'config_url'       => Connection::canView() ? ConfigPage::url(ConfigPage::TAB_CONNECTIONS) : '',
        'unlinked_filter'  => RuntimeAlert::FILTER_UNLINKED,
        'service'          => $serviceId > 0 ? ['id' => $serviceId, 'name' => (string) $service->fields['name']] : null,
    ] + RuntimeAlert::overview((string) ($_GET['filter'] ?? ''), (int) ($_GET['page'] ?? 1), $serviceId));
    Html::footer();

    return;
}
if ($view === Menu::TAB_BENCHMARKS) {
    // Rapports de conformité (#75) : rapports déposés par front/benchmark.form.php ; rien n'est lancé.
    Html::header(Benchmark::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_BENCHMARKS);
    TemplateRenderer::getInstance()->display('@dockerinventory/benchmarks.html.twig', $tabs + [
        'series'     => Benchmark::series(),
        'targets'    => Benchmark::canCreate() ? Benchmark::targets() : ['node' => [], 'cluster' => []],
        'tools'      => Benchmark::toolInfos(),
        'max_mb'     => intdiv(BenchmarkParser::MAX_BYTES, 1024 * 1024),
        'form_url'   => Benchmark::getFormURLForActions(),
        'can_create' => Benchmark::canCreate(),
        'can_purge'  => Benchmark::canPurge(),
    ]);
    Html::footer();

    return;
}
if ($view === Menu::TAB_ACCESS) {
    // Accès et activité : revue des droits des clusters Kubernetes (#90), lue sur clic
    // (front/source.form.php, ManualRead::ACTION_RBAC). Aucune écriture dans les clusters.
    $filter = AccessReview::filter((string) ($_GET['filter'] ?? ''));
    $data = AccessReview::overview($filter);

    Html::header(AccessReview::getTypeName(1), '', 'assets', Menu::class, Menu::TAB_ACCESS);
    TemplateRenderer::getInstance()->display('@dockerinventory/access.html.twig', $tabs + [
        'bindings'    => $data['bindings'],
        'accounts'    => $data['accounts'],
        'counts'      => $data['counts'],
        'clusters'    => $data['clusters'],
        'filter'      => $filter,
        'all_filter'  => AccessReview::FILTER_ALL,
        'severities'  => AccessReview::severityInfos(),
        'levels'      => AccessReview::levelInfos(),
        'powers'      => AccessReview::powerInfos(),
        'subjects'    => AccessReview::subjectInfos(),
        'infos'       => AccessReview::infos(),
        'page_url'    => AccessReview::getPageURL(),
        'read_url'    => ManualRead::formURL(),
        'rbac_action' => ManualRead::ACTION_RBAC,
        'can_run'     => ManualRead::canRun(),
        'form_url'    => Connection::canView() ? Connection::getFormURL() : '',
    ]);
    Html::footer();

    return;
}
if ($view === Menu::TAB_ACCESS_PORTAINER) {
    // Utilisateurs Portainer : revue des accès des serveurs Portainer (#81), lue sur clic (même
    // action que les droits Kubernetes, ManualRead::ACTION_RBAC). Aucune écriture dans Portainer.
    $filter = PortainerAccess::filter((string) ($_GET['filter'] ?? ''));
    $data = PortainerAccess::overview($filter);

    Html::header(PortainerAccess::getTypeName(1), '', 'assets', Menu::class, Menu::TAB_ACCESS_PORTAINER);
    TemplateRenderer::getInstance()->display('@dockerinventory/access_portainer.html.twig', $tabs + [
        'users'       => $data['users'],
        'counts'      => $data['counts'],
        'connections' => $data['connections'],
        'filter'      => $filter,
        'all_filter'  => AccessReview::FILTER_ALL,
        'severities'  => AccessReview::severityInfos(),
        'infos'       => PortainerAccess::infos(),
        'auths'       => PortainerAccess::authInfos(),
        'tokens'      => PortainerAccess::tokenInfos(),
        'page_url'    => PortainerAccess::getPageURL(),
        'read_url'    => ManualRead::formURL(),
        'rbac_action' => ManualRead::ACTION_RBAC,
        'can_run'     => ManualRead::canRun(),
        'form_url'    => Connection::canView() ? Connection::getFormURL() : '',
    ]);
    Html::footer();

    return;
}
if ($view === Menu::TAB_HARDENING) {
    // Configuration à risque : services analysés avec leurs écarts, filtrés par gravité la plus
    // haute ou par exception. Les exceptions s'enregistrent par front/hardening.form.php.
    $filter = (string) ($_GET['filter'] ?? '');
    $filters = array_merge(HardeningMapper::SEVERITIES, [Hardening::FILTER_EXCEPTION, Hardening::FILTER_EXPIRING]);
    if (!in_array($filter, $filters, true)) {
        $filter = '';
    }
    $data = Hardening::overview($filter);

    Html::header(Hardening::getTypeName(1), '', 'assets', Menu::class, Menu::TAB_HARDENING);
    TemplateRenderer::getInstance()->display('@dockerinventory/hardening.html.twig', $tabs + [
        'services'         => $data['services'],
        // Protections des namespaces Kubernetes (#199).
        'namespaces'       => NamespaceInventory::visible(),
        'severities_url'   => (bool) Session::haveRight(Connection::RIGHTNAME, UPDATE)
            ? ConfigPage::url(ConfigPage::TAB_SEVERITIES) : '',
        'counts'           => $data['counts'],
        'rate'             => $data['rate'],
        'rate_serious'     => $data['rate_serious'],
        'filter'           => $filter,
        'exception_filter' => Hardening::FILTER_EXCEPTION,
        'expiring_filter'  => Hardening::FILTER_EXPIRING,
        'remind_days'      => HardeningException::REMIND_DAYS,
        'env_checks'       => Hardening::environmentChecks(),
    ] + Hardening::viewContext());
    Html::footer();

    return;
}
$eolSource = [
    'eol_statuses'   => LifecycleProduct::statusInfos(),
    'eol_watch'      => ImageVersion::FILTER_EOL_WATCH,
    'eol_source'     => LifecycleChecker::current()->sourceState(),
    'eol_source_host' => (string) parse_url(LifecycleClient::configuredUrl(), PHP_URL_HOST),
    'eol_errors'     => LifecycleProduct::errorLabels(),
    'lifecycle_url'  => LifecycleProduct::getPageURL(),
    'can_configure_lifecycle' => LifecycleProduct::canView(),
    'read_url'       => ManualRead::formURL(),
];

if ($view === Menu::TAB_EOL) {
    // Fin de support : « À surveiller » par défaut, « all » pour tout voir.
    $eol = (string) ($_GET['eol'] ?? ImageVersion::FILTER_EOL_WATCH);
    if ($eol !== ImageVersion::FILTER_EOL_WATCH && !in_array($eol, CycleMatcher::STATUSES, true)) {
        $eol = '';
    }
    $eolEnabled = Settings::enabled();
    $data = $eolEnabled ? ImageVersion::overview('', 0, $eol) : ['services' => [], 'eol_counts' => []];

    // Plateforme (#201) : montrée même source désactivée (décalage de version, API retirées).
    $platform = PlatformInventory::components(LifecycleChecker::current());
    foreach ($platform as $i => $component) {
        $platform[$i]['hosts'] = PlatformInventory::hosts($component['connections_id'], $component['nodes']);
    }
    $migrations = PlatformInventory::migrations();

    Html::header(__('Fin de support des images', 'dockerinventory'), '', 'assets', Menu::class, Menu::TAB_EOL);
    TemplateRenderer::getInstance()->display('@dockerinventory/eol.html.twig', $tabs + $eolSource + [
        'eol_enabled' => $eolEnabled,
        'eol'         => $eol,
        'eol_all'     => 'all',
        'rows'        => $data['services'],
        'eol_counts'  => $data['eol_counts'],
        'page_url'    => ImageVersion::getEolURL(),
        'platform'    => $platform,
        // Conteneurs LXC et modèles de Proxmox VE (#82).
        'proxmox'     => ProxmoxInventory::endOfSupport(LifecycleChecker::current()),
        'migrations'  => $migrations,
        'has_kubernetes' => $migrations !== [] || in_array('server', array_column($platform, 'component'), true),
        'skew_policy_url' => PlatformRules::SKEW_POLICY,
        'deprecation_url' => PlatformRules::DEPRECATION_GUIDE,
    ]);
    Html::footer();

    return;
}

if ($view === Menu::TAB_HARBOR) {
    $severity = (string) ($_GET['severity'] ?? '');
    $known = array_merge(
        HarborMapper::SEVERITIES,
        [HarborArtifact::FILTER_CRITICAL_HIGH, HarborArtifact::FILTER_UNKNOWN]
    );
    if (!in_array($severity, $known, true)) {
        $severity = '';
    }
    // Constat de provenance (#76) ; « unmanaged=1 » : ancienne adresse du filtre, gardée.
    $findingInfos = ImageProvenance::findingInfos();
    $finding = (string) ($_GET['finding'] ?? (empty($_GET['unmanaged']) ? '' : ImageProvenance::UNMANAGED));
    if (!isset($findingInfos[$finding])) {
        $finding = '';
    }
    $project = (string) ($_GET['project'] ?? '');
    // Artefacts : par défaut, seulement ceux qui tournent (un dépôt peut en compter des centaines).
    $deployedOnly = ($_GET['artifacts'] ?? 'deployed') !== 'all';
    // Corrigibles maintenant (#92) : une version corrigée existe pour au moins une vulnérabilité.
    $fixable = !empty($_GET['fixable']);
    $data = HarborArtifact::overview($severity, $finding, $project, $deployedOnly, $fixable);
    if (!in_array($project, $data['projects'], true)) {
        $project = '';
    }

    Html::header(HarborArtifact::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_HARBOR);
    TemplateRenderer::getInstance()->display('@dockerinventory/harbor_images.html.twig', $tabs + [
        'deployed'       => $data['deployed'],
        'artifacts'      => $data['artifacts'],
        'counts'         => $data['counts'],
        'deployed_counts' => $data['deployed_counts'],
        'projects'       => $data['projects'],
        'findings'       => $findingInfos,
        'finding_counts' => $data['findings'],
        'finding'        => $finding,
        'managed_hosts'  => $data['managed_hosts'],
        'managed_hidden' => $data['managed_hidden'],
        'severities'     => HarborArtifact::severityInfos(),
        'severity'       => $severity,
        'critical_high'  => HarborArtifact::FILTER_CRITICAL_HIGH,
        'unknown_filter' => HarborArtifact::FILTER_UNKNOWN,
        'project'        => $project,
        'fixable'        => $fixable,
        'fixable_count'  => $data['fixable'],
        // Détail des vulnérabilités d'un artefact visible (#92).
        'detail'         => HarborArtifact::visibleDetail((int) ($_GET['artifact'] ?? 0), $fixable),
        'error_labels'   => Connection::errorLabels(),
        'deployed_only'  => $deployedOnly,
        'has_harbor'     => $hasHarbor,
        'can_configure'  => Connection::canView(),
        'connection_url' => Connection::getSearchURL(),
        'connection_form_url' => Connection::getFormURL(),
        // Lecture de Harbor sur clic (#118).
        'harbor_sources' => Connection::sourceRows([Connection::TYPE_HARBOR]),
        'read_url'       => ManualRead::formURL(),
        'can_run'        => ManualRead::canRun(),
        'form_url'       => Connection::canView() ? Connection::getFormURL() : '',
    ]);
    Html::footer();

    return;
}

$gap = (string) ($_GET['gap'] ?? '');
if ($gap !== ImageVersion::FILTER_OUTDATED && !in_array($gap, VersionComparator::GAPS, true)) {
    $gap = '';
}
$environment = (int) ($_GET['environment'] ?? 0);
$eol = (string) ($_GET['eol'] ?? '');
if ($eol !== ImageVersion::FILTER_EOL_WATCH && !in_array($eol, CycleMatcher::STATUSES, true)) {
    $eol = '';
}
$eolEnabled = Settings::enabled();
if (!$eolEnabled) {
    $eol = '';
}
// Âge des images (#91) : seulement les images non reconstruites depuis plus que le seuil réglé.
$age = (string) ($_GET['age'] ?? '') === ImageVersion::FILTER_AGE_OLD ? ImageVersion::FILTER_AGE_OLD : '';
$data = ImageVersion::overview($gap, $environment, $eol, $age);

Html::header(ImageVersion::getTypeName(2), '', 'assets', Menu::class, Menu::TAB_VERSIONS);
TemplateRenderer::getInstance()->display('@dockerinventory/versions.html.twig', $tabs + $eolSource + [
    'rows'           => $data['services'],
    'unmatched'      => $data['unmatched'],
    'counts'         => $data['counts'],
    'environments'   => $data['environments'],
    'gaps'           => ImageVersion::gapInfos(),
    'gap'            => $gap,
    'outdated'       => ImageVersion::FILTER_OUTDATED,
    'environment'    => $environment,
    'page_url'       => ImageVersion::getOverviewURL(),
    'search_url'     => ImageVersion::getSearchURL(),
    'has_wud'        => countElementsInTable(Connection::getTable(), ['type' => Connection::TYPE_WUD]) > 0,
    'has_registry'   => countElementsInTable(ImageVersion::getTable(), ['source' => ImageVersion::SOURCE_REGISTRY]) > 0,
    'connection_form_url' => Connection::getFormURL(),
    'can_configure'  => Connection::canView(),
    'connection_url' => Connection::getSearchURL(),
    'eol_enabled'    => $eolEnabled,
    'eol'            => $eol,
    'eol_counts'     => $data['eol_counts'],
    'age'            => $age,
    'age_old'        => ImageVersion::FILTER_AGE_OLD,
    'old_count'      => $data['old_count'],
    'image_max_age'  => Settings::imageMaxAge(),
    // Releases Helm des clusters Kubernetes (#88).
    'helm'           => HelmInventory::visible(),
    // Même application à des versions différentes selon l'environnement (#87).
    'comparison'     => ServiceDrift::environments(),
    'environments_url' => Session::haveRight(Connection::RIGHTNAME, UPDATE)
        ? ConfigPage::url(ConfigPage::TAB_ENVIRONMENTS) : '',
]);
Html::footer();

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

namespace GlpiPlugin\Dockerinventory;

use CommonGLPI;

/**
 * Seule entrée de menu d'usage du plugin : Parc > Inventaire Docker (charte commune, section 9).
 * Ses écrans sont des sous-pages reliées par une barre d'onglets commune
 * (templates/_section_nav.html.twig) : services, versions des images, images Harbor et
 * vulnérabilités, analyses importées (#73), fin de support des images, exposition, configuration
 * à risque, accès et activité (revue des droits Kubernetes, #90). Visible avec le droit de lecture
 * du plugin. Les réglages (connexions, registres maîtrisés, fin de support) sont dans la page de
 * configuration du plugin (ConfigPage).
 */
class Menu extends CommonGLPI
{
    public const TAB_SERVICES = 'service';
    public const TAB_VERSIONS = 'versions';
    public const TAB_HARBOR = 'harbor';
    public const TAB_SCANS = 'scans';
    public const TAB_LICENSES = 'licenses';
    public const TAB_EOL = 'eol';
    public const TAB_EXPOSURE = 'exposure';
    public const TAB_HARDENING = 'hardening';
    public const TAB_BENCHMARKS = 'benchmarks';
    public const TAB_NUCLEI = 'nuclei';
    public const TAB_RUNTIME = 'runtime';
    public const TAB_ACCESS = 'access';
    public const TAB_ACCESS_PORTAINER = 'access_portainer';

    public static function getTypeName($nb = 0)
    {
        return __('Inventaire Docker', 'dockerinventory');
    }

    /**
     * @return string
     */
    public static function getIcon()
    {
        return 'ti ti-brand-docker';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return false;
    }

    /**
     * Entrée Parc > Inventaire Docker, qui ouvre la liste des services. Les options donnent le fil
     * d'Ariane de chaque sous-page (Parc > Inventaire Docker > Versions des images...).
     *
     * @return array<string, mixed>|false
     */
    public static function getMenuContent()
    {
        if (!self::canView()) {
            return false;
        }
        $options = [];
        foreach (self::allScreens() as $key => $screen) {
            $options[$key] = [
                'title' => $screen['label'],
                'page'  => $screen['url'],
                'icon'  => $screen['icon'],
            ];
        }
        $options[self::TAB_SERVICES]['links'] = ['search' => Service::getSearchURL(false)];

        return [
            'title'   => self::getTypeName(2),
            'page'    => Service::getSearchURL(false),
            'icon'    => self::getIcon(),
            'options' => $options,
        ];
    }

    /**
     * Écrans de l'entrée, dans l'ordre des onglets (adresses relatives à la racine de GLPI).
     *
     * label : titre de l'écran (menu, fil d'Ariane) ; short : libellé court de l'onglet, pour que la
     * barre des sous-pages tienne sur une ligne à 1280 px dans toutes les langues (#121). Charte
     * commune : 7 onglets au plus ; les écrans rangés sous un onglet sont dans subScreens().
     *
     * sub : libellé de l'écran dans la sous-navigation de son onglet, s'il diffère du titre.
     *
     * @return array<string, array{label: string, short?: string, sub?: string, icon: string, url: string}>
     */
    private static function screens(): array
    {
        return [
            self::TAB_SERVICES => [
                'label' => __('Services', 'dockerinventory'),
                'icon'  => Service::getIcon(),
                'url'   => Service::getSearchURL(false),
            ],
            self::TAB_VERSIONS => [
                'label' => ImageVersion::getTypeName(2),
                'short' => __('Versions', 'dockerinventory'),
                'icon'  => ImageVersion::getIcon(),
                'url'   => ImageVersion::getOverviewURL(false),
            ],
            self::TAB_HARBOR => [
                'label' => __('Images Harbor et vulnérabilités', 'dockerinventory'),
                'short' => 'Harbor',
                'icon'  => HarborArtifact::getIcon(),
                'url'   => HarborArtifact::getPageURL(false),
            ],
            self::TAB_SCANS => [
                'label' => __('Analyses importées', 'dockerinventory'),
                'short' => __('Analyses', 'dockerinventory'),
                'icon'  => ImageScan::getIcon(),
                'url'   => ImageScan::getPageURL(false),
            ],
            self::TAB_EXPOSURE => [
                'label' => Exposure::getTypeName(1),
                'icon'  => Exposure::getIcon(),
                'url'   => Exposure::getPageURL(false),
            ],
            self::TAB_HARDENING => [
                'label' => Hardening::getTypeName(1),
                'icon'  => Hardening::getIcon(),
                'url'   => Hardening::getPageURL(false),
            ],
            self::TAB_ACCESS => [
                'label' => AccessReview::getTypeName(1),
                'short' => __('Accès', 'dockerinventory'),
                // Libellé dans la sous-navigation de l'onglet (#81) : l'écran des droits Kubernetes.
                'sub'   => __('Droits Kubernetes', 'dockerinventory'),
                'icon'  => AccessReview::getIcon(),
                'url'   => AccessReview::getPageURL(false),
            ],
        ];
    }

    /**
     * Écrans rangés sous l'onglet d'un autre (group), atteints par la sous-navigation de cet onglet
     * (subtabs()) et présents dans le fil d'Ariane. Depuis #90, « Fin de support des images »
     * (?view=eol) est rangé sous « Versions » pour laisser la place à « Accès et activité » ; depuis
     * #81, « Utilisateurs Portainer » (?view=access_portainer) est rangé sous « Accès et activité ».
     * Depuis #75, « Rapports de conformité » (?view=benchmarks) est rangé sous « Configuration à risque » ;
     * depuis #74, « Constats Nuclei » (?view=nuclei) est rangé sous « Exposition », comme depuis #202
     * « Alertes d'exécution » (?view=runtime) ;
     * depuis #77, « Licences des composants » (?view=licenses) est rangé sous « Analyses importées ».
     *
     * @return array<string, array{label: string, icon: string, url: string, group: string}>
     */
    private static function subScreens(): array
    {
        return [
            self::TAB_EOL => [
                'label' => __('Fin de support des images', 'dockerinventory'),
                'icon'  => 'ti ti-calendar-x',
                'url'   => ImageVersion::getEolURL(false),
                'group' => self::TAB_VERSIONS,
            ],
            self::TAB_LICENSES => [
                'label' => ImageSbom::getTypeName(2),
                'icon'  => ImageSbom::getIcon(),
                'url'   => ImageSbom::getPageURL(false),
                'group' => self::TAB_SCANS,
            ],
            self::TAB_BENCHMARKS => [
                'label' => Benchmark::getTypeName(2),
                'icon'  => Benchmark::getIcon(),
                'url'   => Benchmark::getPageURL(false),
                'group' => self::TAB_HARDENING,
            ],
            self::TAB_NUCLEI => [
                'label' => NucleiFinding::getTypeName(2),
                'icon'  => NucleiFinding::getIcon(),
                'url'   => NucleiFinding::getPageURL(false),
                'group' => self::TAB_EXPOSURE,
            ],
            self::TAB_RUNTIME => [
                'label' => RuntimeAlert::getTypeName(2),
                'icon'  => RuntimeAlert::getIcon(),
                'url'   => RuntimeAlert::getPageURL(false),
                'group' => self::TAB_EXPOSURE,
            ],
            self::TAB_ACCESS_PORTAINER => [
                'label' => PortainerAccess::getTypeName(1),
                'icon'  => PortainerAccess::getIcon(),
                'url'   => PortainerAccess::getPageURL(false),
                'group' => self::TAB_ACCESS,
            ],
        ];
    }

    /**
     * Onglets puis écrans rangés sous un onglet (menu, fil d'Ariane, sous-navigation).
     *
     * @return array<string, array{label: string, short?: string, sub?: string, icon: string, url: string,
     *     group?: string}>
     */
    private static function allScreens(): array
    {
        return self::screens() + self::subScreens();
    }

    /**
     * Onglets des sous-pages, pour templates/_section_nav.html.twig (adresses complètes).
     *
     * @return list<array{label: string, title: string, icon: string, url: string, active: bool}>
     */
    public static function tabs(string $active): array
    {
        global $CFG_GLPI;

        $activeTab = self::subScreens()[$active]['group'] ?? $active;
        $tabs = [];
        foreach (self::screens() as $key => $screen) {
            $tabs[] = [
                'label'  => $screen['short'] ?? $screen['label'],
                'title'  => $screen['label'],
                'icon'   => $screen['icon'],
                'url'    => (string) $CFG_GLPI['root_doc'] . $screen['url'],
                'active' => $key === $activeTab,
            ];
        }

        return $tabs;
    }

    /**
     * Sous-navigation de l'onglet actif quand il regroupe plusieurs écrans (Versions et Fin de
     * support) : l'écran principal puis ceux qui lui sont rattachés ; vide sinon.
     *
     * @return list<array{label: string, title: string, icon: string, url: string, active: bool}>
     */
    public static function subtabs(string $active): array
    {
        global $CFG_GLPI;

        $screens = self::allScreens();
        $parent = $screens[$active]['group'] ?? $active;
        $members = array_filter(
            $screens,
            static fn (array $screen, string $key): bool => $key === $parent || ($screen['group'] ?? '') === $parent,
            ARRAY_FILTER_USE_BOTH
        );
        if (count($members) < 2) {
            return [];
        }
        $subtabs = [];
        foreach ($members as $key => $screen) {
            $subtabs[] = [
                'label'  => $screen['sub'] ?? $screen['label'],
                'title'  => $screen['label'],
                'icon'   => $screen['icon'],
                'url'    => (string) $CFG_GLPI['root_doc'] . $screen['url'],
                'active' => $key === $active,
            ];
        }

        return $subtabs;
    }
}

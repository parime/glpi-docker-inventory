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

use Config;
use GlpiPlugin\Dockerinventory\Exposure\CombinationRules;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;

/**
 * Combinaisons à risque des services (#85) : un service exposé qui cumule une vulnérabilité grave
 * de son image et/ou un écart de configuration dangereux. Calcul local, à chaque affichage, à partir
 * de ce que le plugin a déjà relevé : exposition (#72), analyses importées et signaux d'exploitation
 * connue (#73, #84), vulnérabilités Harbor (#43) et configuration à risque (#71) avec ses
 * exceptions. Aucun appel extérieur, aucune écriture, aucune action automatique.
 *
 * Affichage : alerte et filtre de la sous-page « Exposition », alerte de l'onglet Exposition d'un
 * service et badge sur la fiche du service. Réglage : exposition prise en compte, dans l'onglet
 * « Exploitation connue » de la configuration du plugin.
 *
 * @phpstan-import-type Combination from CombinationRules
 */
final class RiskCombination
{
    /** Réglage : exposition prise en compte (CombinationRules::SCOPE_SETTINGS). */
    public const SCOPE_SETTING = 'combination_scope';

    public static function getTypeName(int $nb = 0): string
    {
        return _n('Combinaison à risque', 'Combinaisons à risque', $nb, 'dockerinventory');
    }

    public static function getIcon(): string
    {
        return 'ti ti-alert-hexagon';
    }

    /**
     * Exposition prise en compte : Internet seulement (par défaut) ou aussi le réseau de l'hôte.
     */
    public static function scopeSetting(): string
    {
        $values = Config::getConfigurationValues(Lifecycle\Settings::CONTEXT, [self::SCOPE_SETTING]);

        return CombinationRules::normalizeSetting((string) ($values[self::SCOPE_SETTING] ?? ''));
    }

    public static function saveScopeSetting(string $scope): void
    {
        Config::setConfigurationValues(Lifecycle\Settings::CONTEXT, [
            self::SCOPE_SETTING => CombinationRules::normalizeSetting($scope),
        ]);
    }

    /**
     * Désinstallation : réglage retiré.
     */
    public static function uninstallSettings(): void
    {
        Config::deleteConfigurationValues(Lifecycle\Settings::CONTEXT, [self::SCOPE_SETTING]);
    }

    /**
     * Choix du réglage, pour l'onglet de configuration.
     *
     * @return array<string, string>
     */
    public static function scopeChoices(): array
    {
        return [
            CombinationRules::SCOPE_INTERNET => __('Services exposés sur Internet (probable)', 'dockerinventory'),
            CombinationRules::SCOPE_HOST     => __(
                'Aussi les ports publiés sur toutes les adresses de l’hôte',
                'dockerinventory'
            ),
        ];
    }

    /**
     * Combinaisons : libellé, explication lisible, correction conseillée, icône.
     *
     * @return array<string, array{label: string, help: string, fix: string, icon: string}>
     */
    public static function infos(): array
    {
        return [
            CombinationRules::RUNTIME_ALERT => [
                'label' => __('Exposé avec une alerte d’exécution grave', 'dockerinventory'),
                'icon'  => RuntimeAlert::getIcon(),
                'help'  => sprintf(__(
                    'Falco a signalé, depuis moins de %d jours, un comportement anormal dans ce service joignable.',
                    'dockerinventory'
                ), RuntimeAlert::RECENT_DAYS),
                'fix'   => __(
                    'Examiner l’alerte sans attendre ; en cas de doute, isoler le service.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::VULNERABLE_MISCONFIGURED => [
                'label' => __('Exposé, vulnérable et mal configuré', 'dockerinventory'),
                'icon'  => 'ti ti-alert-hexagon',
                'help'  => __(
                    'Une faille connue permet d’entrer dans ce service joignable ; l’écart relevé aggrave l’intrusion.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Corriger d’abord l’image ou retirer l’exposition, puis l’écart de configuration.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::KEV => [
                'label' => __('Exposé avec une vulnérabilité exploitée activement', 'dockerinventory'),
                'icon'  => 'ti ti-flame',
                'help'  => __(
                    'La faille figure au catalogue CISA KEV : des attaques réelles l’utilisent déjà.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Mettre à jour l’image en priorité, ou retirer l’exposition en attendant.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::CRITICAL_VULNERABILITY => [
                'label' => __('Exposé avec une vulnérabilité critique', 'dockerinventory'),
                'icon'  => 'ti ti-bug',
                'help'  => __(
                    'Le service joignable embarque une faille critique connue.',
                    'dockerinventory'
                ),
                'fix'   => __('Mettre à jour l’image vers une version corrigée.', 'dockerinventory'),
            ],
            CombinationRules::HOST_CONTROL => [
                'label' => __('Exposé avec la main sur l’hôte', 'dockerinventory'),
                'icon'  => 'ti ti-crown',
                'help'  => __(
                    'Qui compromet ce service joignable contrôle aussi l’hôte (mode privilégié ou socket du moteur).',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Retirer le mode privilégié ou le socket, ou ne plus exposer ce service.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::WEAK_ISOLATION => [
                'label' => __('Exposé avec un isolement affaibli', 'dockerinventory'),
                'icon'  => 'ti ti-shield-off',
                'help'  => __(
                    'Le service joignable partage des ressources de l’hôte : une intrusion s’y étendrait facilement.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Corriger l’écart de configuration indiqué, ou ne plus exposer ce service.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::PLAINTEXT_SECRET => [
                'label' => __('Exposé avec un secret en clair', 'dockerinventory'),
                'icon'  => 'ti ti-lock-open',
                'help'  => __(
                    'Une intrusion dans ce service joignable donnerait aussitôt les secrets de ses variables.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Utiliser un secret Docker (variable _FILE) ou Kubernetes (secretKeyRef), puis changer le secret.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::NO_NETWORK_POLICY => [
                'label' => __('Exposé dans un namespace sans politique réseau', 'dockerinventory'),
                'icon'  => 'ti ti-network-off',
                'help'  => __(
                    'Une intrusion dans ce service joignable pourrait atteindre librement les autres pods.',
                    'dockerinventory'
                ),
                'fix'   => __(
                    'Créer des politiques réseau dans le namespace, en commençant par un refus par défaut.',
                    'dockerinventory'
                ),
            ],
            CombinationRules::ROOT => [
                'label' => __('Exposé et exécuté en root', 'dockerinventory'),
                'icon'  => 'ti ti-user-exclamation',
                'help'  => __(
                    'Une intrusion dans ce service joignable donnerait directement les droits root du conteneur.',
                    'dockerinventory'
                ),
                'fix'   => __('Définir un utilisateur non privilégié (user, runAsNonRoot).', 'dockerinventory'),
            ],
        ];
    }

    /**
     * Raisons : signaux qui composent une combinaison (les écarts de configuration gardent leur
     * libellé de « Configuration à risque »).
     *
     * @return array<string, string>
     */
    public static function reasonLabels(): array
    {
        $labels = [
            CombinationRules::REASON_INTERNET => __('Exposé sur Internet (probable)', 'dockerinventory'),
            CombinationRules::REASON_HOST     => __('Port publié sur toutes les adresses de l’hôte', 'dockerinventory'),
            CombinationRules::REASON_KEV      => __('Vulnérabilité exploitée activement (CISA KEV)', 'dockerinventory'),
            CombinationRules::REASON_CRITICAL => __('Vulnérabilité critique dans l’image', 'dockerinventory'),
            CombinationRules::REASON_RUNTIME  => __('Alerte d’exécution récente (Falco)', 'dockerinventory'),
        ];
        foreach (Hardening::infos() as $code => $info) {
            $labels[$code] = $info['label'];
        }

        return $labels;
    }

    /**
     * Combinaisons de chaque service, prêtes à afficher.
     *
     * @param array<int, array<string, mixed>> $rows Lignes de la table des services (déjà limitées aux
     *     entités actives par l'appelant), par identifiant.
     * @return array<int, list<array<string, mixed>>> Services sans combinaison absents.
     */
    public static function forServices(array $rows): array
    {
        $signals = self::signals($rows);
        $setting = self::scopeSetting();
        $result = [];
        foreach ($signals as $id => $serviceSignals) {
            $combinations = CombinationRules::evaluate($serviceSignals, $setting);
            if ($combinations !== []) {
                $result[$id] = array_map(self::present(...), $combinations);
            }
        }

        return $result;
    }

    /**
     * Signaux de chaque service actif et exposé : portée, vulnérabilités, écarts ouverts.
     *
     * @param array<int, array<string, mixed>> $rows
     * @return array<int, array{scope: string, kev: int, critical: int, hardening: list<string>,
     *     runtime: bool}>
     */
    public static function signals(array $rows): array
    {
        $exposed = [];
        foreach ($rows as $id => $row) {
            if ((bool) ($row['is_retired'] ?? false)) {
                continue;
            }
            $scope = ExposureMapper::SCOPES[ImageScan::exposureRank($row)] ?? '';
            if (in_array($scope, [ExposureMapper::SCOPE_INTERNET, ExposureMapper::SCOPE_HOST], true)) {
                $exposed[(int) $id] = $row + ['_scope' => $scope];
            }
        }
        if ($exposed === []) {
            return [];
        }
        $scans = ImageScan::vulnerabilitySignals($exposed);
        $exceptions = HardeningException::forServices(array_keys($exposed));
        $runtime = RuntimeAlert::recentByService(array_keys($exposed));
        $signals = [];
        foreach ($exposed as $id => $row) {
            $open = [];
            foreach (Hardening::describe($row, $exceptions[$id] ?? [])['findings'] as $finding) {
                if ($finding['exception'] !== 'active') {
                    $open[] = (string) $finding['code'];
                }
            }
            $signals[$id] = [
                'scope'     => (string) $row['_scope'],
                'kev'       => $scans[$id]['kev'] ?? 0,
                'critical'  => max($scans[$id]['critical'] ?? 0, self::harborCritical($row)),
                'hardening' => $open,
                'runtime'   => ($runtime[$id]['priority'] ?? FalcoMapper::LOWEST) <= FalcoMapper::CRITICAL,
            ];
        }

        return $signals;
    }

    /**
     * Vulnérabilités critiques de l'artefact Harbor rattaché à l'image du service (0 sans analyse).
     *
     * @param array<string, mixed> $row
     */
    private static function harborCritical(array $row): int
    {
        if ((string) ($row['image'] ?? '') === '') {
            return 0;
        }
        $artifact = HarborArtifact::linkService([
            'image'       => (string) $row['image'],
            'tag'         => (string) ($row['tag'] ?? ''),
            'digest'      => (string) ($row['digest'] ?? ''),
            'entities_id' => (int) ($row['entities_id'] ?? 0),
        ])['artifact'];
        if (!is_array($artifact) || ($artifact['scan_status'] ?? '') !== HarborMapper::STATUS_SUCCESS) {
            return 0;
        }

        return (int) ($artifact['critical'] ?? 0);
    }

    /**
     * Gravité la plus haute de combinaisons présentées, '' si aucune.
     *
     * @param list<array<string, mixed>> $combinations
     */
    public static function worst(array $combinations): string
    {
        foreach (HardeningMapper::SEVERITIES as $severity) {
            if (in_array($severity, array_column($combinations, 'severity'), true)) {
                return $severity;
            }
        }

        return '';
    }

    /**
     * @param Combination $combination
     * @return array<string, mixed>
     */
    private static function present(array $combination): array
    {
        $info = self::infos()[$combination['code']];
        $reasons = self::reasonLabels();
        $severity = Hardening::severityInfos()[$combination['severity']];

        return $combination + [
            'label'          => $info['label'],
            'help'           => $info['help'],
            'fix'            => $info['fix'],
            'icon'           => $info['icon'],
            'severity_label' => $severity['label'],
            'severity_color' => $severity['color'],
            'severity_icon'  => $severity['icon'],
            'reason_labels'  => array_map(
                static fn (string $code): string => $reasons[$code] ?? $code,
                $combination['reasons']
            ),
        ];
    }
}

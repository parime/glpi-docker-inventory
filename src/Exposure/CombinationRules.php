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

namespace GlpiPlugin\Dockerinventory\Exposure;

use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;

/**
 * Combinaisons à risque (#85) : calcul pur, sans base ni réseau, à partir des signaux déjà relevés
 * pour un service (portée de son exposition #72, vulnérabilités de son image #73/#84, écarts de
 * configuration #71). Une combinaison part toujours d'un service exposé.
 *
 * Règles, de la plus précise à la plus simple (gravité sur Internet / sur le réseau de l'hôte) :
 * - exposé + vulnérabilité critique ou exploitée (KEV) + écart critique ou haut : critique / haute ;
 * - exposé + vulnérabilité exploitée activement (KEV) : critique / haute ;
 * - exposé + vulnérabilité critique : haute / moyenne ;
 * - exposé + écart critique (mode privilégié, socket du moteur) : critique / haute ;
 * - exposé + écart haut (réseau ou processus de l'hôte, capacités dangereuses, montage sensible) :
 *   haute / moyenne ;
 * - exposé + secret en clair dans une variable d'environnement (#200) : haute / moyenne ;
 * - exposé + namespace Kubernetes sans aucune politique réseau (#199) : haute / moyenne ;
 * - exposé + alerte d'exécution récente, de priorité critique ou plus grave (#202) : critique / haute ;
 * - exposé + exécution en root : moyenne / basse.
 * La combinaison triple remplace les autres ; sinon une combinaison « vulnérabilité », une
 * combinaison « configuration » (la plus grave de chaque famille), la combinaison « secret en
 * clair » et la combinaison « sans politique réseau » au plus. L'alerte d'exécution s'ajoute
 * toujours. Les écarts du namespace (#199)
 * n'entrent pas dans les familles « configuration » et « vulnérabilité mal configurée », quelle que
 * soit la gravité choisie pour eux.
 *
 * Les variables d'environnement ne sont examinées que si la connexion le demande (#200) : sinon, un
 * secret en clair n'entre pas dans le calcul. Seul le code de l'écart arrive ici.
 *
 * @phpstan-type Signals array{scope: string, kev: int, critical: int, hardening: list<string>,
 *     runtime?: bool}
 * @phpstan-type Combination array{code: string, severity: string, scope: string, reasons: list<string>}
 */
final class CombinationRules
{
    public const VULNERABLE_MISCONFIGURED = 'exposed_vulnerable_misconfigured';
    public const KEV = 'exposed_kev';
    public const CRITICAL_VULNERABILITY = 'exposed_critical_vulnerability';
    public const HOST_CONTROL = 'exposed_host_control';
    public const WEAK_ISOLATION = 'exposed_weak_isolation';
    public const PLAINTEXT_SECRET = 'exposed_plaintext_secret';
    public const NO_NETWORK_POLICY = 'exposed_no_network_policy';
    public const RUNTIME_ALERT = 'exposed_runtime_alert';
    public const ROOT = 'exposed_root';

    /** Combinaisons, dans l'ordre d'affichage. */
    public const CODES = [
        self::RUNTIME_ALERT, self::VULNERABLE_MISCONFIGURED, self::KEV, self::CRITICAL_VULNERABILITY,
        self::HOST_CONTROL, self::WEAK_ISOLATION, self::PLAINTEXT_SECRET, self::NO_NETWORK_POLICY, self::ROOT,
    ];

    /** Raisons qui ne sont pas des écarts de configuration (les écarts gardent leur code #71). */
    public const REASON_INTERNET = 'internet';
    public const REASON_HOST = 'host';
    public const REASON_KEV = 'kev';
    public const REASON_CRITICAL = 'critical_vulnerability';
    public const REASON_RUNTIME = 'runtime_alert';

    /** Réglage : exposition prise en compte. */
    public const SCOPE_INTERNET = 'internet';
    public const SCOPE_HOST = 'host';
    public const SCOPE_SETTINGS = [self::SCOPE_INTERNET, self::SCOPE_HOST];

    /** Gravité de chaque combinaison : [sur Internet, sur le réseau de l'hôte]. */
    private const SEVERITIES = [
        self::RUNTIME_ALERT            => [HardeningMapper::SEVERITY_CRITICAL, HardeningMapper::SEVERITY_HIGH],
        self::VULNERABLE_MISCONFIGURED => [HardeningMapper::SEVERITY_CRITICAL, HardeningMapper::SEVERITY_HIGH],
        self::KEV                      => [HardeningMapper::SEVERITY_CRITICAL, HardeningMapper::SEVERITY_HIGH],
        self::CRITICAL_VULNERABILITY   => [HardeningMapper::SEVERITY_HIGH, HardeningMapper::SEVERITY_MEDIUM],
        self::HOST_CONTROL             => [HardeningMapper::SEVERITY_CRITICAL, HardeningMapper::SEVERITY_HIGH],
        self::WEAK_ISOLATION           => [HardeningMapper::SEVERITY_HIGH, HardeningMapper::SEVERITY_MEDIUM],
        self::PLAINTEXT_SECRET         => [HardeningMapper::SEVERITY_HIGH, HardeningMapper::SEVERITY_MEDIUM],
        self::NO_NETWORK_POLICY        => [HardeningMapper::SEVERITY_HIGH, HardeningMapper::SEVERITY_MEDIUM],
        self::ROOT                     => [HardeningMapper::SEVERITY_MEDIUM, HardeningMapper::SEVERITY_LOW],
    ];

    /**
     * Combinaisons d'un service.
     *
     * @param Signals $signals `scope` : portée la plus large de ses expositions (ExposureMapper::SCOPES,
     *     '' s'il n'est pas exposé) ; `kev` et `critical` : vulnérabilités exploitées activement et
     *     critiques de son image ; `hardening` : codes des écarts ouverts (sans exception en cours) ;
     *     `runtime` : alerte d'exécution récente et grave (#202).
     * @param string $setting self::SCOPE_INTERNET (Internet seulement) ou self::SCOPE_HOST (aussi
     *     les ports publiés sur toutes les adresses de l'hôte).
     * @return list<Combination> Les plus graves d'abord.
     */
    public static function evaluate(array $signals, string $setting = self::SCOPE_INTERNET): array
    {
        $scope = $signals['scope'];
        $internet = $scope === ExposureMapper::SCOPE_INTERNET;
        if (!$internet && !($scope === ExposureMapper::SCOPE_HOST && $setting === self::SCOPE_HOST)) {
            return [];
        }
        $exposure = $internet ? self::REASON_INTERNET : self::REASON_HOST;

        $vulnerabilities = [];
        if ($signals['kev'] > 0) {
            $vulnerabilities[] = self::REASON_KEV;
        }
        if ($signals['critical'] > 0) {
            $vulnerabilities[] = self::REASON_CRITICAL;
        }
        $bySeverity = [];
        foreach (array_unique($signals['hardening']) as $code) {
            if (isset(HardeningMapper::RULES[$code]) && !in_array($code, HardeningMapper::NAMESPACE_RULES, true)) {
                $bySeverity[HardeningMapper::severity($code)][] = $code;
            }
        }
        $critical = $bySeverity[HardeningMapper::SEVERITY_CRITICAL] ?? [];
        $high = $bySeverity[HardeningMapper::SEVERITY_HIGH] ?? [];
        $root = in_array(HardeningMapper::ROOT_USER, $signals['hardening'], true);

        $combinations = [];
        $triple = $vulnerabilities !== [] && ($critical !== [] || $high !== []);
        if ($triple) {
            // La combinaison triple remplace les autres (sauf l'absence de politique réseau).
            $combinations[] = self::combination(
                self::VULNERABLE_MISCONFIGURED,
                $internet,
                [$exposure, ...$vulnerabilities, ...$critical, ...$high]
            );
        } elseif ($signals['kev'] > 0) {
            $combinations[] = self::combination(self::KEV, $internet, [$exposure, ...$vulnerabilities]);
        } elseif ($signals['critical'] > 0) {
            $combinations[] = self::combination(
                self::CRITICAL_VULNERABILITY,
                $internet,
                [$exposure, self::REASON_CRITICAL]
            );
        }
        if (!$triple) {
            // Le secret en clair n'affaiblit pas l'isolement : sa propre combinaison (#200).
            $isolation = array_values(array_diff($high, [HardeningMapper::PLAINTEXT_SECRET]));
            if ($critical !== []) {
                $combinations[] = self::combination(self::HOST_CONTROL, $internet, [$exposure, ...$critical]);
            } elseif ($isolation !== []) {
                $combinations[] = self::combination(self::WEAK_ISOLATION, $internet, [$exposure, ...$isolation]);
            } elseif ($root) {
                $combinations[] = self::combination(self::ROOT, $internet, [$exposure, HardeningMapper::ROOT_USER]);
            }
            if ($isolation !== $high) {
                $combinations[] = self::combination(
                    self::PLAINTEXT_SECRET,
                    $internet,
                    [$exposure, HardeningMapper::PLAINTEXT_SECRET]
                );
            }
        }
        if (in_array(HardeningMapper::NO_NETWORK_POLICY, $signals['hardening'], true)) {
            $combinations[] = self::combination(
                self::NO_NETWORK_POLICY,
                $internet,
                [$exposure, HardeningMapper::NO_NETWORK_POLICY]
            );
        }
        if ($signals['runtime'] ?? false) {
            $combinations[] = self::combination(self::RUNTIME_ALERT, $internet, [$exposure, self::REASON_RUNTIME]);
        }
        $rank = array_flip(HardeningMapper::SEVERITIES);
        $order = array_flip(self::CODES);
        usort(
            $combinations,
            static fn (array $a, array $b): int
                => [$rank[$a['severity']], $order[$a['code']]] <=> [$rank[$b['severity']], $order[$b['code']]]
        );

        return $combinations;
    }

    /**
     * Réglage lu de façon défensive : Internet seulement par défaut.
     */
    public static function normalizeSetting(string $setting): string
    {
        return in_array($setting, self::SCOPE_SETTINGS, true) ? $setting : self::SCOPE_INTERNET;
    }

    /**
     * @param list<string> $reasons
     * @return Combination
     */
    private static function combination(string $code, bool $internet, array $reasons): array
    {
        return [
            'code'     => $code,
            'severity' => self::SEVERITIES[$code][$internet ? 0 : 1],
            'scope'    => $internet ? ExposureMapper::SCOPE_INTERNET : ExposureMapper::SCOPE_HOST,
            'reasons'  => array_values(array_unique($reasons)),
        ];
    }
}

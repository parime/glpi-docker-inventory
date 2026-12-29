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

namespace GlpiPlugin\Dockerinventory\Kubernetes;

use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;

/**
 * Protections d'un namespace (#199), fonctions pures sur les réponses de l'API : politiques réseau
 * (NetworkPolicy, networking.k8s.io/v1) et étiquettes Pod Security Admission. Lecture seule.
 *
 * Sémantique reprise de la documentation officielle de Kubernetes, et d'elle seule :
 * - NetworkPolicy, `podSelector` vide (tous les pods du namespace), refus par défaut, politiques
 *   additives : https://kubernetes.io/docs/concepts/services-networking/network-policies/
 * - `policyTypes` absent : « Ingress » toujours, « Egress » seulement si la politique a des règles
 *   de sortie : https://kubernetes.io/docs/reference/kubernetes-api/policy-resources/network-policy-v1/
 * - `matchLabels` et `matchExpressions` (In, NotIn, Exists, DoesNotExist), toutes les conditions
 *   devant être vraies :
 *   https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors
 * - étiquettes `pod-security.kubernetes.io/{enforce,audit,warn}`, niveaux privileged, baseline,
 *   restricted : https://kubernetes.io/docs/concepts/security/pod-security-admission/
 *
 * L'effet réel d'une NetworkPolicy dépend du plugin réseau (CNI) du cluster, que l'API ne permet
 * pas de vérifier.
 *
 * La couverture d'une charge est calculée sur les étiquettes de son modèle de pod : les étiquettes
 * ajoutées aux pods par les contrôleurs (pod-template-hash, nom du pod d'un StatefulSet...) ne
 * sont pas prises en compte.
 *
 * @phpstan-type Policy array{selector: array<mixed>, ingress: bool, egress: bool,
 *     deny_ingress: bool, deny_egress: bool, open_ingress: bool, open_egress: bool}
 * @phpstan-type Pod array{namespace: string, workload: string, labels: array<string, string>}
 * @phpstan-type Network array{count: int, deny_ingress: bool, deny_egress: bool,
 *     uncovered_ingress: list<string>, uncovered_egress: list<string>}
 */
final class NamespacePosture
{
    public const LABEL_PREFIX = 'pod-security.kubernetes.io/';

    public const MODES = ['enforce', 'audit', 'warn'];

    public const LEVELS = ['privileged', 'baseline', 'restricted'];

    /**
     * Niveaux Pod Security de chaque namespace ; '' : pas d'étiquette.
     *
     * @param list<array<string, mixed>> $namespaces Liste de l'API (/api/v1/namespaces).
     * @return array<string, array{enforce: string, audit: string, warn: string}> Par nom.
     */
    public static function levels(array $namespaces): array
    {
        $result = [];
        foreach ($namespaces as $item) {
            $metadata = self::arr($item['metadata'] ?? null);
            $name = $metadata['name'] ?? null;
            if (!is_string($name) || $name === '') {
                continue;
            }
            $labels = self::arr($metadata['labels'] ?? null);
            $levels = ['enforce' => '', 'audit' => '', 'warn' => ''];
            foreach (self::MODES as $mode) {
                $value = $labels[self::LABEL_PREFIX . $mode] ?? null;
                $levels[$mode] = is_string($value) ? mb_substr(trim($value), 0, 32) : '';
            }
            $result[$name] = $levels;
        }

        return $result;
    }

    /**
     * Le niveau imposé bloque-t-il des pods dangereux ? Seuls baseline et restricted le font.
     */
    public static function isEnforced(string $level): bool
    {
        return $level === 'baseline' || $level === 'restricted';
    }

    /**
     * Politiques réseau par namespace.
     *
     * @param list<array<string, mixed>> $items Liste de l'API (networkpolicies).
     * @return array<string, list<Policy>>
     */
    public static function policies(array $items): array
    {
        $result = [];
        foreach ($items as $item) {
            $namespace = self::arr($item['metadata'] ?? null)['namespace'] ?? null;
            if (!is_string($namespace) || $namespace === '') {
                continue;
            }
            $spec = self::arr($item['spec'] ?? null);
            $types = self::policyTypes($spec);
            $selector = self::arr($spec['podSelector'] ?? null);
            $ingress = in_array('Ingress', $types, true);
            $egress = in_array('Egress', $types, true);
            $inRules = self::arr($spec['ingress'] ?? null);
            $outRules = self::arr($spec['egress'] ?? null);
            $all = self::selectsAll($selector);
            $result[$namespace][] = [
                'selector'     => $selector,
                'ingress'      => $ingress,
                'egress'       => $egress,
                // Refus par défaut : tous les pods, direction concernée, aucune règle.
                'deny_ingress' => $all && $ingress && $inRules === [],
                'deny_egress'  => $all && $egress && $outRules === [],
                // Ouverture totale : tous les pods, une règle vide (tout est permis).
                'open_ingress' => $all && $ingress && self::hasEmptyRule($inRules),
                'open_egress'  => $all && $egress && self::hasEmptyRule($outRules),
            ];
        }

        return $result;
    }

    /**
     * Directions d'une politique, avec la valeur par défaut officielle quand `policyTypes` manque.
     *
     * @param array<mixed> $spec
     * @return list<string>
     */
    public static function policyTypes(array $spec): array
    {
        $types = array_values(array_intersect(
            ['Ingress', 'Egress'],
            array_filter(self::arr($spec['policyTypes'] ?? null), 'is_string')
        ));
        if (self::arr($spec['policyTypes'] ?? null) !== []) {
            return $types;
        }

        return self::arr($spec['egress'] ?? null) !== [] ? ['Ingress', 'Egress'] : ['Ingress'];
    }

    /**
     * Le sélecteur vise-t-il un pod portant ces étiquettes ? Un sélecteur vide vise tous les pods ;
     * un opérateur inconnu ne vise rien.
     *
     * @param array<mixed> $selector
     * @param array<string, string> $labels
     */
    public static function selects(array $selector, array $labels): bool
    {
        foreach (self::arr($selector['matchLabels'] ?? null) as $key => $value) {
            if (!array_key_exists($key, $labels) || !is_scalar($value) || $labels[$key] !== (string) $value) {
                return false;
            }
        }
        foreach (self::arr($selector['matchExpressions'] ?? null) as $expression) {
            $expression = self::arr($expression);
            $key = is_string($expression['key'] ?? null) ? $expression['key'] : '';
            $values = array_map(
                'strval',
                array_values(array_filter(self::arr($expression['values'] ?? null), 'is_scalar'))
            );
            $has = array_key_exists($key, $labels);
            $matches = match ($expression['operator'] ?? null) {
                'In'           => $has && in_array($labels[$key], $values, true),
                'NotIn'        => !$has || !in_array($labels[$key], $values, true),
                'Exists'       => $has,
                'DoesNotExist' => !$has,
                default        => false,
            };
            if (!$matches) {
                return false;
            }
        }

        return true;
    }

    /**
     * Politiques d'un namespace face à ses charges.
     *
     * @param list<Policy> $policies
     * @param list<Pod> $pods Charges du namespace (une entrée par charge).
     * @return Network
     */
    public static function network(array $policies, array $pods): array
    {
        $uncovered = ['ingress' => [], 'egress' => []];
        foreach ($pods as $pod) {
            foreach (array_keys($uncovered) as $direction) {
                foreach ($policies as $policy) {
                    if ($policy[$direction] && self::selects($policy['selector'], $pod['labels'])) {
                        continue 2;
                    }
                }
                $uncovered[$direction][] = $pod['workload'];
            }
        }
        $has = static fn (string $key): bool => in_array(true, array_column($policies, $key), true);

        return [
            'count'             => count($policies),
            // Les politiques s'additionnent : une ouverture totale annule le refus par défaut.
            'deny_ingress'      => $has('deny_ingress') && !$has('open_ingress'),
            'deny_egress'       => $has('deny_egress') && !$has('open_egress'),
            'uncovered_ingress' => $uncovered['ingress'],
            'uncovered_egress'  => $uncovered['egress'],
        ];
    }

    /**
     * Écarts d'une charge dus à son namespace (HardeningMapper::NAMESPACE_RULES). Politiques non lues
     * ($network null) : aucun écart réseau, l'absence de politique ne serait pas prouvée. Sans aucune
     * politique, un seul écart réseau (les deux directions sont ouvertes).
     *
     * @param array{enforce: string, audit: string, warn: string} $levels
     * @param Network|null $network
     * @return array<string, string> Code => détail.
     */
    public static function findings(array $levels, ?array $network, string $namespace, string $workload): array
    {
        $findings = [];
        if ($network !== null && $network['count'] === 0) {
            $findings[HardeningMapper::NO_NETWORK_POLICY] = $namespace;
        } elseif ($network !== null) {
            if (in_array($workload, $network['uncovered_ingress'], true)) {
                $findings[HardeningMapper::INGRESS_UNRESTRICTED] = $namespace;
            }
            if (in_array($workload, $network['uncovered_egress'], true)) {
                $findings[HardeningMapper::EGRESS_UNRESTRICTED] = $namespace;
            }
        }
        if (!self::isEnforced($levels['enforce'])) {
            $findings[HardeningMapper::POD_SECURITY_OPEN] = $levels['enforce'] === ''
                ? $namespace : $namespace . ' : enforce=' . $levels['enforce'];
        }

        return $findings;
    }

    /**
     * @param array<mixed> $selector
     */
    private static function selectsAll(array $selector): bool
    {
        return self::arr($selector['matchLabels'] ?? null) === []
            && self::arr($selector['matchExpressions'] ?? null) === [];
    }

    /**
     * @param array<mixed> $rules
     */
    private static function hasEmptyRule(array $rules): bool
    {
        foreach ($rules as $rule) {
            if ($rule === []) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<mixed>
     */
    private static function arr(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }
}

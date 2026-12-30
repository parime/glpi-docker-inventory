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

namespace GlpiPlugin\Dockerinventory\Helm;

use GlpiPlugin\Dockerinventory\Version\TagSelector;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;

/**
 * Releases Helm déduites des étiquettes des objets Kubernetes déjà lus par l'import (#88), fonctions
 * pures. Helm range ses releases dans des Secrets, qui portent aussi les valeurs de déploiement (donc
 * parfois des mots de passe) : le plugin ne les lit jamais et n'en demande pas le droit. La révision et
 * l'état de la release, qui n'existent que là, ne sont donc pas connus.
 *
 * - Étiquette app.kubernetes.io/managed-by = Helm, annotations meta.helm.sh/release-name et
 *   meta.helm.sh/release-namespace, posées par Helm lui-même sur chaque objet :
 *   https://helm.sh/docs/topics/advanced/
 * - Étiquettes helm.sh/chart (« nom-version », « + » remplacé par « _ ») et app.kubernetes.io/version,
 *   recommandées aux auteurs de charts, donc parfois absentes :
 *   https://helm.sh/docs/chart_best_practices/labels/
 * - Les objets d'un sous-chart portent le nom de la release et leur propre chart : une ligne par chart,
 *   sans désigner un chart « principal » que les étiquettes ne donnent pas.
 *
 * @phpstan-type Release array{name: string, namespace: string, chart: string, chart_version: string,
 *     app_version: string}
 */
final class HelmMapper
{
    /** Listes de l'import où les releases sont cherchées. */
    public const RESOURCES = [
        'deployments', 'statefulsets', 'daemonsets', 'cronjobs', 'services', 'ingresses', 'networkpolicies',
    ];

    /**
     * Étiquette peut-être coupée : les charts la limitent à 63 caractères, puis retirent un « - » final
     * (modèle de « helm create » : trunc 63 | trimSuffix "-").
     */
    private const LABEL_CUT = 62;

    /**
     * @param list<array<string, mixed>> $items Objets Kubernetes, toutes ressources confondues.
     * @param callable(string): bool $isExcluded Namespace ignoré par la connexion ?
     * @return list<Release>
     */
    public static function releases(array $items, callable $isExcluded): array
    {
        $seen = [];
        foreach ($items as $item) {
            $metadata = is_array($item['metadata'] ?? null) ? $item['metadata'] : [];
            $labels = is_array($metadata['labels'] ?? null) ? $metadata['labels'] : [];
            $annotations = is_array($metadata['annotations'] ?? null) ? $metadata['annotations'] : [];
            $name = self::text($annotations['meta.helm.sh/release-name'] ?? null);
            if ($name === '' || self::text($labels['app.kubernetes.io/managed-by'] ?? null) !== 'Helm') {
                continue;
            }
            $objectNamespace = self::text($metadata['namespace'] ?? null);
            $namespace = self::text($annotations['meta.helm.sh/release-namespace'] ?? null);
            $namespace = $namespace !== '' ? $namespace : $objectNamespace;
            if ($isExcluded($namespace) || $isExcluded($objectNamespace)) {
                continue;
            }
            [$chart, $version] = self::chart(self::text($labels['helm.sh/chart'] ?? null));
            $app = self::text($labels['app.kubernetes.io/version'] ?? null);
            $seen[$namespace . "\0" . $name][$chart][$version][$app]
                = ($seen[$namespace . "\0" . $name][$chart][$version][$app] ?? 0) + 1;
        }
        ksort($seen, SORT_STRING);

        $releases = [];
        foreach ($seen as $key => $charts) {
            [$namespace, $name] = explode("\0", (string) $key);
            if (count($charts) > 1) {
                // Objets sans étiquette helm.sh/chart : la release est déjà décrite par les autres.
                unset($charts['']);
            }
            ksort($charts, SORT_STRING);
            foreach ($charts as $chart => $versions) {
                $version = self::mostUsed(array_map('array_sum', $versions));
                $releases[] = [
                    'name'          => $name,
                    'namespace'     => $namespace,
                    'chart'         => (string) $chart,
                    'chart_version' => $version,
                    'app_version'   => self::mostUsed($versions[$version]),
                ];
            }
        }

        return $releases;
    }

    /**
     * Nom et version de l'étiquette helm.sh/chart (« ingress-nginx-4.11.3 », « cert-manager-v1.16.2 »,
     * « rancher-monitoring-104.1.0_up57.0.3 »). Version vide si elle n'est pas SemVer
     * (https://helm.sh/docs/topics/charts/#charts-and-versioning) ou si l'étiquette a pu être coupée.
     *
     * @return array{0: string, 1: string}
     */
    public static function chart(string $label): array
    {
        if (
            strlen($label) < self::LABEL_CUT
            && preg_match('/^([A-Za-z0-9][A-Za-z0-9._-]*?)-(v?\d+\.\d+\.\d+(?:[-_].+)?)$/', $label, $m) === 1
            && VersionComparator::isTrackable($m[2])
        ) {
            return [$m[1], $m[2]];
        }

        return [$label, ''];
    }

    /**
     * Valeur portée par le plus d'objets ; à égalité, la version la plus récente.
     *
     * @param array<array-key, int> $counts
     */
    private static function mostUsed(array $counts): string
    {
        $values = array_map('strval', array_keys($counts));
        usort($values, static fn (string $a, string $b): int => [$counts[$b], TagSelector::compare($b, $a)]
            <=> [$counts[$a], 0]);

        return $values[0] ?? '';
    }

    private static function text(mixed $value): string
    {
        return is_string($value) ? mb_substr(trim($value), 0, 255) : '';
    }
}

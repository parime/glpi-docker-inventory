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

namespace GlpiPlugin\Dockerinventory\Tests;

/**
 * Objets Kubernetes étiquetés comme par Helm (https://helm.sh/docs/topics/advanced/ et
 * https://helm.sh/docs/chart_best_practices/labels/) et index de dépôt de charts au format documenté
 * (https://helm.sh/docs/topics/chart_repository/), données fictives.
 */
final class HelmFixture
{
    /**
     * Métadonnées d'un objet d'une release.
     *
     * @return array<string, mixed>
     */
    public static function metadata(string $release, string $chart, string $app = '', string $namespace = ''): array
    {
        return [
            'labels' => array_filter([
                'app.kubernetes.io/managed-by' => 'Helm',
                'helm.sh/chart'                => $chart,
                'app.kubernetes.io/version'    => $app,
            ]),
            'annotations' => array_filter([
                'meta.helm.sh/release-name'      => $release,
                'meta.helm.sh/release-namespace' => $namespace,
            ]),
        ];
    }

    /**
     * index.yaml comme l'écrit « helm repo index ».
     *
     * @param array<string, list<string>> $charts Chart => versions.
     */
    public static function index(array $charts): string
    {
        $yaml = "apiVersion: v1\nentries:\n";
        foreach ($charts as $name => $versions) {
            $yaml .= '  ' . $name . ":\n";
            foreach ($versions as $version) {
                $yaml .= "  - apiVersion: v2\n    appVersion: 9.9.9\n    created: \"2026-01-02T03:04:05.6Z\"\n"
                    . "    dependencies:\n    - name: commun\n      version: 0.0.1\n"
                    . "    description: |\n      Chart fictif\n\n      version: 99.0.0\n"
                    . "    name: " . $name . "\n    urls:\n    - " . $name . '-' . $version . ".tgz\n"
                    . '    version: ' . $version . "\n";
            }
        }

        return $yaml . "generated: \"2026-01-02T03:04:05.6Z\"\n";
    }
}

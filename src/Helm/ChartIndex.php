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

use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

/**
 * Lecture d'un index de dépôt de charts Helm (index.yaml), fonctions pures.
 *
 * Format : https://helm.sh/docs/topics/chart_repository/#the-index-file (« entries » : nom du chart =>
 * liste de versions). Un index public pèse plusieurs mégaoctets : seul le bloc du chart demandé est
 * découpé, dans la mise en forme de « helm repo index », puis lu par symfony/yaml (sans objets ni
 * balises). Tout autre contenu est refusé, rien n'est deviné.
 */
final class ChartIndex
{
    /** Taille maximale du bloc d'un seul chart. */
    public const MAX_CHART_BYTES = 6 * 1024 * 1024;

    /**
     * Versions publiées d'un chart, vide si l'index ne le connaît pas.
     *
     * @return list<string>
     * @throws HelmException
     */
    public static function versions(string $index, string $chart): array
    {
        if (preg_match('/^entries:[ \t]*(\{\})?[ \t]*\r?$/m', $index, $m, PREG_OFFSET_CAPTURE) !== 1) {
            throw new HelmException(HelmException::UNEXPECTED);
        }
        $start = strpos($index, "\n  " . $chart . ':', $m[0][1]);
        if ($chart === '' || $start === false) {
            return [];
        }
        // Fin du bloc : clé suivante (même retrait), ou retour au premier niveau.
        $found = preg_match('/\n(?:  [^\s-]|[^\s])/', $index, $next, PREG_OFFSET_CAPTURE, $start + 1);
        $end = $found === 1 ? $next[0][1] : strlen($index);
        if ($end - $start > self::MAX_CHART_BYTES) {
            throw new HelmException(HelmException::TOO_LARGE);
        }
        try {
            $data = Yaml::parse('entries:' . substr($index, $start, $end - $start));
        } catch (ParseException) {
            throw new HelmException(HelmException::UNEXPECTED);
        }
        $releases = is_array($data) && is_array($data['entries'] ?? null) ? ($data['entries'][$chart] ?? null) : null;
        if (!is_array($releases)) {
            throw new HelmException(HelmException::UNEXPECTED);
        }
        $versions = [];
        foreach ($releases as $release) {
            $version = is_array($release) ? ($release['version'] ?? null) : null;
            if (is_string($version) && $version !== '' && strlen($version) <= 255) {
                $versions[] = $version;
            }
        }

        return $versions;
    }
}

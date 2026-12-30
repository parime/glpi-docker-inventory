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

namespace GlpiPlugin\Dockerinventory\Harbor;

use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Artefacts d'une connexion Harbor qui tournent : les seuls dont le détail des vulnérabilités (#92) ou
 * le SBOM (#77) est lu.
 */
final class DeployedArtifacts
{
    /**
     * @return array<int, array{artifact: array<string, mixed>, service: array<string, mixed>}> Par
     *     identifiant d'artefact, avec un des services qui le font tourner.
     */
    public static function of(int $connectionId): array
    {
        global $DB;

        // Artefacts et connexions relus : l'import vient de les changer.
        HarborArtifact::resetCache();
        $entities = [];
        foreach (HarborArtifact::harborTargets() as $target) {
            if ($target['id'] === $connectionId) {
                $entities = $target['entities'];
            }
        }
        if ($entities === []) {
            return [];
        }
        $services = [];
        $rows = $DB->request([
            'SELECT'   => ['image', 'tag', 'digest', 'entities_id'],
            'DISTINCT' => true,
            'FROM'     => Service::getTable(),
            'WHERE'    => ['is_retired' => 0, 'entities_id' => $entities, ['NOT' => ['image' => '']]],
        ]);
        foreach ($rows as $row) {
            $services[] = $row;
        }
        HarborArtifact::preload($services);
        $deployed = [];
        foreach ($services as $service) {
            $artifact = HarborArtifact::linkService([
                'image'       => (string) $service['image'],
                'tag'         => (string) $service['tag'],
                'digest'      => (string) $service['digest'],
                'entities_id' => (int) $service['entities_id'],
            ])['artifact'];
            if ($artifact !== null && (int) $artifact['plugin_dockerinventory_connections_id'] === $connectionId) {
                $deployed[(int) $artifact['id']] = ['artifact' => $artifact, 'service' => $service];
            }
        }

        return $deployed;
    }
}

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

namespace GlpiPlugin\Dockerinventory\Drift;

use GlpiPlugin\Dockerinventory\Version\VersionComparator;

/**
 * Même application dans plusieurs environnements (#87) : mêmes entité, application (nom de la stack
 * sans l'environnement) et service. Calcul pur, sans base ni réseau.
 *
 * Deux étiquettes différentes => versions différentes. Une même étiquette numérotée => même version. Une
 * même étiquette mobile (latest...) ne prouve rien : les empreintes tranchent, sinon « non vérifié ».
 *
 * @phpstan-type Deployment array{id: int, entity: int, application: string, service: string,
 *     environment: string, image: string, tag: string, digest: string}
 * @phpstan-type Group array{application: string, service: string, status: string,
 *     environments: array<string, list<Deployment>>}
 */
final class EnvironmentComparator
{
    /**
     * @param list<Deployment> $deployments Services actifs dont l'environnement est connu.
     * @return list<Group> Applications présentes dans au moins deux environnements : versions
     *     différentes d'abord, puis non vérifiées, puis identiques.
     */
    public static function groups(array $deployments): array
    {
        $byKey = [];
        foreach ($deployments as $deployment) {
            $key = implode("\n", [$deployment['entity'], $deployment['application'], $deployment['service']]);
            // « Production » et « production » : même environnement, première écriture affichée.
            $byKey[$key][mb_strtolower($deployment['environment'])][] = $deployment;
        }
        $groups = [];
        foreach ($byKey as $environments) {
            if (count($environments) < 2) {
                continue;
            }
            $all = array_merge(...array_values($environments));
            $named = [];
            foreach ($environments as $list) {
                $named[$list[0]['environment']] = $list;
            }
            ksort($named);
            $groups[] = [
                'application'  => $all[0]['application'],
                'service'      => $all[0]['service'],
                'status'       => self::status($all),
                'environments' => $named,
            ];
        }
        $rank = array_flip(DriftComparator::STATUSES);
        usort($groups, static fn (array $a, array $b): int => [$rank[$a['status']], $a['application'], $a['service']]
            <=> [$rank[$b['status']], $b['application'], $b['service']]);

        return $groups;
    }

    /**
     * @param list<Deployment> $deployments
     */
    private static function status(array $deployments): string
    {
        $versions = [];
        $digests = [];
        $unknown = false;
        $trackable = true;
        foreach ($deployments as $deployment) {
            if ($deployment['image'] === '' || $deployment['tag'] . $deployment['digest'] === '') {
                $unknown = true;
                continue;
            }
            // Registre et projet ignorés : une image peut être recopiée d'un registre à l'autre.
            $name = strtolower(basename($deployment['image']));
            $versions[$name . ':' . (string) preg_replace('/^v(?=\d)/i', '', $deployment['tag'])] = true;
            $digests[$deployment['digest']] = true;
            $trackable = $trackable && VersionComparator::isTrackable($deployment['tag']);
        }
        if (count($versions) > 1) {
            return DriftComparator::STATUS_DRIFT;
        }
        if ($unknown) {
            return DriftComparator::STATUS_UNVERIFIED;
        }
        if ($trackable) {
            return DriftComparator::STATUS_OK;
        }
        if (isset($digests[''])) {
            return DriftComparator::STATUS_UNVERIFIED;
        }

        return count($digests) > 1 ? DriftComparator::STATUS_DRIFT : DriftComparator::STATUS_OK;
    }
}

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

use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Détail des vulnérabilités des artefacts Harbor déployés (#92) : version corrigée et score CVSS de
 * chacune. Option de la connexion Harbor (« harbor_details »), désactivée par défaut : elle demande
 * un appel par image et, au compte robot, un droit de plus (« Artifact Addition : Read »).
 *
 * Lecture bornée : seulement les artefacts qui tournent, seulement quand leur analyse a changé, au
 * plus MAX_READS par passage. Une erreur ici ne change ni l'état ni les données de la lecture de
 * Harbor ; elle est gardée à part dans le compte rendu (« details »).
 *
 * @phpstan-type Details array{enabled: bool, read: int, pending: int, error: string}
 */
final class ArtifactFindings
{
    public const TABLE = 'glpi_plugin_dockerinventory_harborfindings';

    /** Rapports lus par passage : le reste attend le suivant (une heure). */
    public const MAX_READS = 25;

    /**
     * Lit les rapports qui manquent ou dont l'analyse a changé.
     *
     * @return Details
     */
    public static function refresh(Connection $connection, HarborClient $client, string $now): array
    {
        global $DB;

        $details = ['enabled' => (int) ($connection->fields['harbor_details'] ?? 0) === 1,
            'read' => 0, 'pending' => 0, 'error' => ''];
        if (!$details['enabled']) {
            return $details;
        }
        $connectionId = (int) $connection->getID();
        $artifacts = self::deployed($connectionId);
        $known = [];
        $rows = $DB->request([
            'SELECT' => ['id', 'plugin_dockerinventory_harborartifacts_id', 'scan_time'],
            'FROM'   => self::TABLE,
            'WHERE'  => ['plugin_dockerinventory_connections_id' => $connectionId],
        ]);
        foreach ($rows as $row) {
            $artifactId = (int) $row['plugin_dockerinventory_harborartifacts_id'];
            if (!isset($artifacts[$artifactId])) {
                // Image qui ne tourne plus, ou sans vulnérabilité : son détail ne sert plus.
                $DB->delete(self::TABLE, ['id' => (int) $row['id']]);
                continue;
            }
            $known[$artifactId] = (string) $row['scan_time'];
        }
        foreach ($artifacts as $id => $artifact) {
            if (isset($known[$id]) && $known[$id] === (string) $artifact['scan_time']) {
                continue;
            }
            if ($details['error'] !== '' || $details['read'] >= self::MAX_READS) {
                $details['pending']++;
                continue;
            }
            $values = ['findings' => '[]', 'truncated' => 0, 'cvss4' => null, 'error' => ''];
            try {
                $project = (string) $artifact['project'];
                $report = HarborReportMapper::report($client->vulnerabilities(
                    $project,
                    substr((string) $artifact['repository'], strlen($project) + 1),
                    (string) $artifact['digest']
                ));
                if ($report === null) {
                    $values['error'] = RegistryException::UNEXPECTED;
                } else {
                    $values = [
                        'findings'  => (string) json_encode(
                            $report['findings'],
                            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
                        ),
                        'truncated' => (int) $report['truncated'],
                        'cvss4'     => $report['cvss4'],
                        'error'     => '',
                    ];
                }
            } catch (RegistryException $e) {
                if ($e->getMessage() !== RegistryException::NOT_FOUND) {
                    // Droit manquant, limite atteinte, serveur en panne : inutile d'insister.
                    $details['error'] = $e->getMessage();
                    $details['pending']++;
                    continue;
                }
                // Rapport disparu : retenu jusqu'à la prochaine analyse, pas redemandé chaque heure.
                $values['error'] = RegistryException::NOT_FOUND;
            }
            $DB->updateOrInsert(self::TABLE, $values + [
                'plugin_dockerinventory_connections_id' => $connectionId,
                'scan_time'                             => $artifact['scan_time'],
                'date_mod'                              => $now,
            ], ['plugin_dockerinventory_harborartifacts_id' => $id]);
            $details['read']++;
        }

        return $details;
    }

    /**
     * Artefacts de la connexion qui tournent, analysés, avec au moins une vulnérabilité.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function deployed(int $connectionId): array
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
        $artifacts = [];
        foreach ($services as $service) {
            $artifact = HarborArtifact::linkService([
                'image'       => (string) $service['image'],
                'tag'         => (string) $service['tag'],
                'digest'      => (string) $service['digest'],
                'entities_id' => (int) $service['entities_id'],
            ])['artifact'];
            if (
                $artifact !== null
                && (int) $artifact['plugin_dockerinventory_connections_id'] === $connectionId
                && $artifact['scan_status'] === HarborMapper::STATUS_SUCCESS
                && (int) $artifact['total'] > 0
            ) {
                $artifacts[(int) $artifact['id']] = $artifact;
            }
        }

        return $artifacts;
    }

    /**
     * Score CVSS v4 le plus haut de chaque artefact, pour les listes : seulement s'il est fourni et
     * si le détail lu est bien celui de l'analyse actuelle.
     *
     * @return array<int, float>
     */
    public static function cvss4(): array
    {
        global $DB;

        $scores = [];
        $rows = $DB->request([
            'SELECT'     => [
                'f.plugin_dockerinventory_harborartifacts_id AS artifact', 'f.cvss4', 'f.scan_time',
                'a.scan_time AS current_scan',
            ],
            'FROM'       => self::TABLE . ' AS f',
            'INNER JOIN' => [
                HarborArtifact::getTable() . ' AS a' => [
                    'ON' => ['f' => 'plugin_dockerinventory_harborartifacts_id', 'a' => 'id'],
                ],
            ],
            'WHERE'      => [['NOT' => ['f.cvss4' => null]]]
                + (new DbUtils())->getEntitiesRestrictCriteria('a', '', '', true),
        ]);
        foreach ($rows as $row) {
            if ((string) $row['scan_time'] === (string) $row['current_scan']) {
                $scores[(int) $row['artifact']] = (float) $row['cvss4'];
            }
        }

        return $scores;
    }

    /**
     * Détail d'un artefact, prêt pour templates/_harbor_findings.html.twig.
     *
     * @param array<string, mixed> $artifact Ligne de l'artefact, déjà visible de l'utilisateur.
     * @return array{enabled: bool, state: string, error: string, findings: list<array<string, mixed>>,
     *     truncated: bool, has_v4: bool}
     */
    public static function present(array $artifact): array
    {
        global $DB;

        $connection = $DB->request([
            'SELECT' => ['harbor_details'],
            'FROM'   => Connection::getTable(),
            'WHERE'  => ['id' => (int) $artifact['plugin_dockerinventory_connections_id']],
        ])->current();
        $view = ['enabled' => (int) ($connection['harbor_details'] ?? 0) === 1, 'state' => 'pending',
            'error' => '', 'findings' => [], 'truncated' => false, 'has_v4' => false];
        if (!$view['enabled']) {
            return ['state' => 'disabled'] + $view;
        }
        $row = $DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['plugin_dockerinventory_harborartifacts_id' => (int) $artifact['id']],
        ])->current();
        if (!is_array($row) || (string) $row['scan_time'] !== (string) $artifact['scan_time']) {
            return $view;
        }
        if ((string) $row['error'] !== '') {
            return ['state' => 'error', 'error' => (string) $row['error']] + $view;
        }
        $findings = json_decode((string) $row['findings'], true);

        return [
            'state'     => 'read',
            'findings'  => ImageScan::findings(is_array($findings) ? $findings : []),
            'truncated' => (int) $row['truncated'] === 1,
            'has_v4'    => $row['cvss4'] !== null,
        ] + $view;
    }

    /**
     * Option désactivée ou connexion supprimée : détail retiré.
     */
    public static function forget(int $connectionId): void
    {
        global $DB;

        $DB->delete(self::TABLE, ['plugin_dockerinventory_connections_id' => $connectionId]);
    }
}

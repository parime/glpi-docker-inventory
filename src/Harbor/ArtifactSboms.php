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

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Scan\SbomParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;

/**
 * SBOM des artefacts Harbor déployés (#77), produits par Harbor lui-même : accessoire « sbom.harbor »
 * de l'artefact, lu en SPDX par « additions/sbom ». Option de la connexion (« harbor_sbom »),
 * désactivée par défaut : un appel par image, et le droit « Artifact Addition : Read ».
 *
 * https://github.com/goharbor/harbor/blob/main/api/v2.0/swagger.yaml (additions, accessories)
 * https://github.com/goharbor/harbor/blob/main/src/controller/artifact/processor/sbom/sbom.go : la
 * lecture porte sur l'empreinte de l'accessoire, pas sur celle de l'image.
 *
 * Lecture bornée : images qui tournent, SBOM nouveau ou changé, MAX_READS par passage. Le plugin ne
 * demande jamais à Harbor de produire un SBOM. Un SBOM déposé par une personne n'est pas remplacé.
 *
 * @phpstan-type Report array{enabled: bool, read: int, pending: int, without: int, failed: list<string>, error: string}
 */
final class ArtifactSboms
{
    public const MAX_READS = 25;

    private const ACCESSORY = 'sbom.harbor';

    /**
     * @return Report
     */
    public static function emptyReport(): array
    {
        return ['enabled' => false, 'read' => 0, 'pending' => 0, 'without' => 0, 'failed' => [], 'error' => ''];
    }

    /**
     * Accessoire SBOM d'un artefact de la liste de Harbor, null sans SBOM.
     *
     * @param array<mixed> $artifact Élément de GET .../artifacts?with_accessory=true.
     * @return array{digest: string, size: int}|null
     */
    public static function accessory(array $artifact): ?array
    {
        foreach (is_array($artifact['accessories'] ?? null) ? $artifact['accessories'] : [] as $accessory) {
            if (
                is_array($accessory) && ($accessory['type'] ?? null) === self::ACCESSORY
                && is_string($accessory['digest'] ?? null)
                && preg_match('/^sha256:[a-f0-9]{64}$/', $accessory['digest']) === 1
            ) {
                return ['digest' => $accessory['digest'], 'size' => (int) ($accessory['size'] ?? 0)];
            }
        }

        return null;
    }

    /**
     * @param array<int, array{digest: string, size: int}|null> $accessories Par identifiant d'artefact lu :
     *     null sans SBOM ; un artefact absent n'a pas été lu cette fois.
     * @return Report « failed » : empreintes des SBOM illisibles, pas relus (leur contenu ne peut changer).
     */
    public static function refresh(Connection $connection, HarborClient $client, array $accessories): array
    {
        global $DB;

        $report = ['enabled' => (int) ($connection->fields['harbor_sbom'] ?? 0) === 1] + self::emptyReport();
        if (!$report['enabled']) {
            return $report;
        }
        $connectionId = (int) $connection->getID();
        $entityId = (int) $connection->fields['entities_id'];
        $previous = json_decode((string) ($connection->fields['last_scan_report'] ?? ''), true);
        $failed = is_array($previous['sboms']['failed'] ?? null) ? $previous['sboms']['failed'] : [];
        $attempts = 0;
        $known = [];
        $manual = [];
        $rows = $DB->request([
            'SELECT' => ['id', 'image_key', 'tag', 'digest', 'sbom_digest', 'plugin_dockerinventory_connections_id'],
            'FROM'   => ImageSbom::getTable(),
            'WHERE'  => ['entities_id' => $entityId, 'plugin_dockerinventory_connections_id' => [0, $connectionId]],
        ]);
        foreach ($rows as $row) {
            $key = self::key((string) $row['image_key'], (string) $row['tag'], (string) $row['digest']);
            if ((int) $row['plugin_dockerinventory_connections_id'] === 0) {
                $manual[$key] = true;
            } else {
                $known[$key] = ['id' => (int) $row['id'], 'sbom' => (string) $row['sbom_digest']];
            }
        }
        foreach (DeployedArtifacts::of($connectionId) as $id => $deployed) {
            $image = strtolower((string) $deployed['service']['image']);
            $tag = (string) $deployed['service']['tag'];
            $digest = (string) $deployed['artifact']['digest'];
            $key = self::key(WudMapper::referenceKey($image), $tag, $digest);
            $current = $known[$key] ?? null;
            unset($known[$key]);
            $accessory = $accessories[$id] ?? null;
            if ($accessory === null) {
                $report['without'] += array_key_exists($id, $accessories) && !isset($manual[$key]) ? 1 : 0;
                continue;
            }
            if (isset($manual[$key]) || ($current !== null && $current['sbom'] === $accessory['digest'])) {
                continue;
            }
            if (in_array($accessory['digest'], $failed, true)) {
                $report['failed'][] = $accessory['digest'];
                continue;
            }
            if ($report['error'] !== '' || $attempts >= self::MAX_READS) {
                $report['pending']++;
                continue;
            }
            $attempts++;
            try {
                self::read($client, $deployed['artifact'], $accessory, [
                    'image' => $image, 'tag' => $tag, 'digest' => $digest,
                ], ['entities_id' => $entityId, 'plugin_dockerinventory_connections_id' => $connectionId]);
                $report['read']++;
            } catch (ScanReportException) {
                $report['failed'][] = $accessory['digest'];
            } catch (RegistryException $e) {
                // Droit manquant, limite atteinte, serveur en panne : inutile d'insister.
                $report['error'] = $e->getMessage();
                $report['pending']++;
            }
        }
        if ($known !== []) {
            // Images qui ne tournent plus.
            $DB->delete(ImageSbom::getTable(), ['id' => array_column($known, 'id')]);
        }

        return $report;
    }

    /**
     * Lit et enregistre un SBOM.
     *
     * @param array<string, mixed> $artifact
     * @param array{digest: string, size: int} $accessory
     * @param array{image: string, tag: string, digest: string} $image
     * @param array<string, int> $context
     * @throws RegistryException
     * @throws ScanReportException
     */
    private static function read(
        HarborClient $client,
        array $artifact,
        array $accessory,
        array $image,
        array $context
    ): void {
        if ($accessory['size'] > SbomParser::MAX_BYTES) {
            throw new ScanReportException(ScanReportException::TOO_LARGE);
        }
        $project = (string) $artifact['project'];
        $repository = substr((string) $artifact['repository'], strlen($project) + 1);
        $sbom = SbomParser::parse($client->sbom($project, $repository, $accessory['digest']), $image['image']);
        $id = ImageSbom::store($image + $sbom, $context + [
            'is_recursive' => 1,
            'filename'     => '',
            'users_id'     => 0,
            'sbom_digest'  => $accessory['digest'],
        ]);

        if ($id <= 0) {
            throw new RegistryException(RegistryException::UNEXPECTED);
        }
    }

    private static function key(string $image, string $tag, string $digest): string
    {
        return implode("\n", [$image, $tag, $digest]);
    }

    /**
     * Option désactivée ou connexion supprimée : SBOM lus dans Harbor retirés.
     */
    public static function forget(int $connectionId): void
    {
        global $DB;

        if ($connectionId > 0) {
            $DB->delete(ImageSbom::getTable(), ['plugin_dockerinventory_connections_id' => $connectionId]);
        }
    }
}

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

namespace GlpiPlugin\Dockerinventory\Digest;

use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;

/**
 * Constats du récapitulatif (#86), lus dans les tables du plugin et rangés par entité du service :
 * aucun appel sortant, rien n'est écrit.
 *
 * @phpstan-import-type Fact from DigestRules
 */
final class FactCollector
{
    /** @var array<int, array<int, array<string, mixed>>> Services actifs, par entité puis identifiant. */
    private array $services = [];

    /** @var list<array<string, mixed>>|null Lignes de version avec une version majeure disponible. */
    private ?array $majorVersions = null;

    /**
     * @param list<string> $sections Rubriques lues.
     * @param list<int>|null $entities Entités lues ; null : toutes (tâche automatique).
     */
    public function __construct(private readonly array $sections, private readonly ?array $entities = null)
    {
        HarborArtifact::resetCache();
        // Avec image, ou conteneur LXC (#82) dont le système est connu.
        $known = ['OR' => [['NOT' => ['image' => '']], ['NOT' => ['os_product' => '']]]];
        foreach ($this->rows(['is_retired' => 0, $known]) as $row) {
            $this->services[(int) $row['entities_id']][(int) $row['id']] = $row;
        }
    }

    /**
     * Entités qui ont au moins un service, retiré ou non.
     *
     * @return list<int>
     */
    public function entities(): array
    {
        global $DB;

        $entities = [];
        foreach ([Service::getTable(), ImageVersion::getTable()] as $table) {
            foreach (
                $DB->request([
                    'SELECT' => ['entities_id'], 'DISTINCT' => true, 'FROM' => $table, 'WHERE' => $this->scope(),
                ]) as $row
            ) {
                $entities[(int) $row['entities_id']] = true;
            }
        }
        ksort($entities);

        return array_keys($entities);
    }

    /**
     * Constats d'une entité ; services retirés : depuis la date donnée.
     *
     * @return list<Fact>
     */
    public function collect(int $entity, string $since): array
    {
        $facts = [];
        foreach ($this->sections as $section) {
            $facts[] = match ($section) {
                DigestRules::SECTION_VULNERABILITIES => $this->vulnerabilities($entity),
                DigestRules::SECTION_VERSIONS        => $this->versions($entity),
                DigestRules::SECTION_EOL             => $this->endOfSupport($entity),
                DigestRules::SECTION_RETIRED         => $this->retired($entity, $since),
                default                              => [],
            };
        }

        return array_merge(...$facts);
    }

    /**
     * Vulnérabilités critiques et hautes : une par une avec l'analyse importée de l'image, sinon les
     * nombres donnés par Harbor.
     *
     * @return list<Fact>
     */
    private function vulnerabilities(int $entity): array
    {
        $services = $this->services[$entity] ?? [];
        $severe = ImageScan::severeFindings($services, $entity);
        HarborArtifact::preload($services);
        $facts = [];
        foreach ($services as $id => $service) {
            if (isset($severe[$id])) {
                foreach ($severe[$id] as $cve => $severity) {
                    $facts[] = self::fact(DigestRules::SECTION_VULNERABILITIES, 'v:' . $id . ':' . $cve, $service, [
                        'cve'      => (string) $cve,
                        'severity' => $severity,
                    ]);
                }
                continue;
            }
            $artifact = HarborArtifact::linkService([
                'image'       => (string) $service['image'],
                'tag'         => (string) $service['tag'],
                'digest'      => (string) $service['digest'],
                'entities_id' => $entity,
            ])['artifact'];
            if ($artifact !== null && $artifact['scan_status'] === HarborMapper::STATUS_SUCCESS) {
                // Nombres retenus même à zéro : une hausse ultérieure se compare au dernier relevé.
                $facts[] = self::fact(DigestRules::SECTION_VULNERABILITIES, 'h:' . $id, $service)
                    + ['counts' => [(int) $artifact['critical'], (int) $artifact['high']]];
            }
        }

        return $facts;
    }

    /**
     * Versions majeures disponibles, y compris celles des conteneurs sans service.
     *
     * @return list<Fact>
     */
    private function versions(int $entity): array
    {
        global $DB;

        $this->majorVersions ??= array_values(iterator_to_array($DB->request([
            'FROM'  => ImageVersion::getTable(),
            'WHERE' => ['gap' => VersionComparator::GAP_MAJOR],
            'ORDER' => 'id',
        ])));
        $facts = [];
        foreach ($this->majorVersions as $row) {
            $serviceId = (int) $row['plugin_dockerinventory_services_id'];
            $service = $this->services[$entity][$serviceId] ?? null;
            if ($service === null) {
                if ($serviceId > 0 || (int) $row['entities_id'] !== $entity) {
                    // Service retiré ou d'une autre entité.
                    continue;
                }
                $service = ['id' => 0, 'name' => (string) $row['containers'], 'image' => (string) $row['image']];
            }
            $latest = (string) $row['latest_tag'];
            $key = 'm:' . $serviceId . ':' . $row['image'] . ':' . DigestRules::major($latest);
            $facts[$key] = self::fact(DigestRules::SECTION_VERSIONS, $key, $service, [
                'from' => (string) $row['deployed_tag'],
                'to'   => $latest,
            ]);
        }

        return array_values($facts);
    }

    /**
     * Images en fin de support, ou bientôt (seuil réglé dans la configuration du plugin).
     *
     * @return list<Fact>
     */
    private function endOfSupport(int $entity): array
    {
        $checker = LifecycleChecker::current();
        $facts = [];
        foreach ($this->services[$entity] ?? [] as $id => $service) {
            $state = (string) $service['image'] !== ''
                ? $checker->evaluate((string) $service['image'], (string) $service['tag'])
                : $checker->evaluateProduct((string) $service['os_product'], (string) $service['os_version']);
            if (!in_array($state['status'], [CycleMatcher::STATUS_EOL, CycleMatcher::STATUS_SOON], true)) {
                continue;
            }
            $key = implode(':', ['e', $id, $state['product'], $state['cycle'], $state['status']]);
            $facts[] = self::fact(DigestRules::SECTION_EOL, $key, $service, [
                'product' => (string) $state['product'],
                'cycle'   => (string) $state['cycle'],
                'status'  => (string) $state['status'],
                'eol'     => (string) $state['eol'],
            ]);
        }

        return $facts;
    }

    /**
     * @return list<Fact>
     */
    private function retired(int $entity, string $since): array
    {
        $facts = [];
        $where = ['is_retired' => 1, 'date_retired' => ['>=', $since], 'entities_id' => $entity];
        foreach ($this->rows($where) as $row) {
            $date = (string) $row['date_retired'];
            $facts[] = self::fact(DigestRules::SECTION_RETIRED, 'r:' . $row['id'] . ':' . $date, $row, [
                'date' => $date,
            ]);
        }

        return $facts;
    }

    /**
     * @param array<string, mixed> $service
     * @param array<string, string> $data
     * @return Fact
     */
    private static function fact(string $section, string $key, array $service, array $data = []): array
    {
        $tag = (string) ($service['tag'] ?? '');

        return [
            'section'     => $section,
            'key'         => $key,
            'services_id' => (int) $service['id'],
            'service'     => (string) $service['name'],
            'stack'       => (string) ($service['stack_name'] ?? ''),
            'image'       => (string) $service['image'] . ($tag !== '' ? ':' . $tag : ''),
            'data'        => $data,
        ];
    }

    /**
     * @param array<int|string, mixed> $where
     * @return iterable<array<string, mixed>>
     */
    private function rows(array $where): iterable
    {
        global $DB;

        return $DB->request([
            'SELECT' => [
                'id', 'name', 'stack_name', 'entities_id', 'image', 'tag', 'digest', 'date_retired',
                'os_product', 'os_version',
            ],
            'FROM'   => Service::getTable(),
            'WHERE'  => $where + $this->scope(),
            'ORDER'  => ['stack_name', 'name', 'id'],
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function scope(): array
    {
        return match ($this->entities) {
            null    => [],
            []      => ['entities_id' => -1],
            default => ['entities_id' => $this->entities],
        };
    }
}

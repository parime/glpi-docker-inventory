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

namespace GlpiPlugin\Dockerinventory;

use DbUtils;
use GlpiPlugin\Dockerinventory\Compat\Base\ImageSbomBase;
use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\License\LicenseExpression;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Scan\ImportRightsTrait;
use GlpiPlugin\Dockerinventory\Scan\SbomParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;
use Session;

/**
 * SBOM d'une image (#77) : composants et licences, d'après un fichier SPDX ou CycloneDX déposé par une
 * personne ou lu dans Harbor (Harbor\ArtifactSboms). Un SBOM par entité, image, tag et empreinte.
 *
 * Les licences distinctes et leurs compteurs sont gardés à part des composants : les listes ne lisent
 * qu'eux ; les composants, des milliers par image, ne sont lus que pour l'image ouverte, en une fois.
 * Un composant sans licence dans le SBOM est « inconnue », jamais complété.
 *
 * Droits : ceux des analyses importées (ImageScan). Rattachement aux services : ImageScan::link().
 *
 * @phpstan-import-type License from LicenseExpression
 */
class ImageSbom extends ImageSbomBase
{
    use ImportRightsTrait;

    /** Droit des analyses importées. */
    public const RIGHTNAME = ImageScan::RIGHTNAME;

    /** Images, ou composants, avec une licence surveillée. */
    public const FILTER_WATCHED = 'watched';
    /** Images, ou composants, dont une licence est inconnue. */
    public const FILTER_UNKNOWN = 'unknown';
    public const FILTERS = [self::FILTER_WATCHED, self::FILTER_UNKNOWN];

    /** Composants par page. */
    public const PAGE_SIZE = 100;

    /** Licences affichées dans la liste générale (les surveillées d'abord). */
    public const MAX_LICENSES = 100;

    /** Colonnes lues pour les listes : jamais les composants. */
    private const LIST_COLUMNS = [
        'id', 'name', 'entities_id', 'image', 'image_key', 'tag', 'digest', 'format', 'format_version', 'tool',
        'sbom_date', 'total', 'unknown', 'licenses', 'is_truncated', 'filename',
        'plugin_dockerinventory_connections_id', 'date_mod',
    ];

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Licences des composants', 'dockerinventory')
            : __('SBOM d’image', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-license';
    }

    /**
     * @param array<string, scalar> $params
     */
    public static function getPageURL(bool $full = true, array $params = []): string
    {
        return ImageVersion::getOverviewURL($full) . '?'
            . http_build_query(['view' => Menu::TAB_LICENSES] + array_filter($params, static fn ($v) => $v !== ''));
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/sbom.form.php';
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            ScanReportException::UNKNOWN_FORMAT => __(
                'Format non reconnu : SBOM en JSON attendu, SPDX 2 ou CycloneDX 1.',
                'dockerinventory'
            ),
            ScanReportException::NO_IMAGE => __(
                'Image décrite inconnue : indiquez-la (nom:tag) dans le formulaire.',
                'dockerinventory'
            ),
            ScanReportException::TOO_MANY => sprintf(
                __('Le fichier compte plus de %d licences différentes.', 'dockerinventory'),
                SbomParser::MAX_LICENSES
            ),
        ] + ImageScan::errorLabels();
    }

    /**
     * @return array<string, string>
     */
    public static function formatLabels(): array
    {
        return [SbomParser::FORMAT_SPDX => 'SPDX', SbomParser::FORMAT_CYCLONEDX => 'CycloneDX'];
    }

    /**
     * Ce que le SBOM dit d'une licence surveillée : un fait, jamais un avis juridique.
     *
     * @return array<string, array{label: string, color: string, icon: string, help: string}>
     */
    public static function levelInfos(): array
    {
        return [
            LicenseExpression::APPLIES => [
                'label' => __('Surveillée', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-eye-exclamation',
                'help'  => __('Une licence de votre liste est donnée pour ce composant.', 'dockerinventory'),
            ],
            LicenseExpression::UNCLEAR => [
                'label' => __('À vérifier', 'dockerinventory'),
                'color' => 'info',
                'icon'  => 'ti ti-help-circle',
                'help'  => __(
                    'Une licence de votre liste est citée, sans que le SBOM dise comment les licences se combinent.',
                    'dockerinventory'
                ),
            ],
            LicenseExpression::CHOICE => [
                'label' => __('Au choix', 'dockerinventory'),
                'color' => 'info',
                'icon'  => 'ti ti-arrows-split-2',
                'help'  => __(
                    'Une licence de votre liste est proposée au choix (OR) avec une autre qui n’y est pas.',
                    'dockerinventory'
                ),
            ],
        ];
    }

    /**
     * Importe un SBOM dans l'entité active (remplace celui de la même image, tag et empreinte).
     *
     * @return array{ok: bool, message: string, id: int}
     */
    public static function import(string $content, string $filename, string $reference = ''): array
    {
        if (!self::canCreate()) {
            return self::refusal(__('Vous n’avez pas le droit d’importer une analyse.', 'dockerinventory'));
        }
        try {
            $sbom = SbomParser::parse($content, $reference);
        } catch (ScanReportException $e) {
            return self::refusal(self::errorLabels()[$e->reason] ?? __('Fichier refusé.', 'dockerinventory'));
        }
        $id = self::store($sbom, [
            'entities_id' => (int) Session::getActiveEntity(),
            'filename'    => mb_substr(basename(str_replace('\\', '/', $filename)), 0, 255),
            'users_id'    => (int) Session::getLoginUserID(),
            // Dépôt d'une personne : le SBOM n'est plus tenu par la lecture de Harbor.
            'plugin_dockerinventory_connections_id' => 0,
            'sbom_digest' => '',
        ]);

        return $id > 0
            ? ['ok' => true, 'message' => sprintf(
                __('SBOM importé : %1$s, %2$d composants dont %3$d sans licence connue.', 'dockerinventory'),
                self::nameOf($sbom),
                $sbom['total'],
                $sbom['unknown']
            ), 'id' => $id]
            : self::refusal(__('Le SBOM n’a pas pu être enregistré.', 'dockerinventory'));
    }

    /**
     * Enregistre un SBOM lu ; remplace celui de la même entité, image, tag et empreinte.
     *
     * @param array<string, mixed> $sbom Voir SbomParser::parse().
     * @param array<string, mixed> $context Entité, fichier, personne, connexion.
     * @return int Identifiant, 0 en cas d'échec.
     */
    public static function store(array $sbom, array $context): int
    {
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        $criteria = [
            'entities_id' => $context['entities_id'],
            'image_key'   => WudMapper::referenceKey((string) $sbom['image']),
            'tag'         => $sbom['tag'],
            'digest'      => $sbom['digest'],
        ];
        $values = [
            'name'           => mb_substr(self::nameOf($sbom), 0, 255),
            'image'          => $sbom['image'],
            'format'         => $sbom['format'],
            'format_version' => $sbom['format_version'],
            'tool'           => $sbom['tool'],
            'sbom_date'      => $sbom['sbom_date'] ?? 'NULL',
            'total'          => $sbom['total'],
            'unknown'        => $sbom['unknown'],
            'licenses'       => (string) json_encode($sbom['licenses'], $flags),
            'components'     => (string) json_encode($sbom['components'], $flags),
            'is_truncated'   => $sbom['truncated'] ? 1 : 0,
        ] + $context;
        $item = new self();
        if ($item->getFromDBByCrit($criteria)) {
            return $item->update(['id' => $item->getID()] + $values, false) ? $item->getID() : 0;
        }

        return (int) $item->add($values + $criteria, [], false);
    }

    /**
     * @param array<string, mixed> $sbom
     */
    private static function nameOf(array $sbom): string
    {
        return $sbom['image'] . ($sbom['tag'] !== '' ? ':' . $sbom['tag'] : '');
    }

    /**
     * @return array{ok: bool, message: string, id: int}
     */
    private static function refusal(string $message): array
    {
        return ['ok' => false, 'message' => $message, 'id' => 0];
    }

    /**
     * Supprime un SBOM visible (entités actives).
     */
    public static function remove(int $id): bool
    {
        $item = new self();

        return self::canPurge() && $item->can($id, PURGE) && $item->delete(['id' => $id], true);
    }

    /**
     * Écran « Licences des composants » : une ligne par image, licences rencontrées, compteurs.
     *
     * @return array{sboms: list<array<string, mixed>>, licenses: list<array<string, mixed>>,
     *     licenses_total: int, counts: array<string, int>}
     */
    public static function overview(string $filter = ''): array
    {
        $rows = self::visible();
        $services = self::services();
        $byId = [];
        foreach (ImageScan::link($rows, $services) as $serviceId => $link) {
            $byId[$link['scan']][] = [
                'name'  => (string) $services[$serviceId]['name'],
                'stack' => (string) $services[$serviceId]['stack_name'],
                'url'   => Service::getFormURLWithID($serviceId),
                'exact' => $link['method'] === HarborLinker::METHOD_DIGEST,
                'method' => ImageScan::methodLabels()[$link['method']] ?? '',
            ];
        }
        $watched = LicenseSettings::get();
        $counts = [
            'images'   => count($rows),
            'watched'  => 0,
            'unknown'  => 0,
            'services' => count($services),
            'covered'  => array_sum(array_map('count', $byId)),
        ];
        $sboms = [];
        $licenses = [];
        foreach ($rows as $row) {
            $sbom = self::present($row, $watched) + ['services' => $byId[(int) $row['id']] ?? []];
            $counts['watched'] += $sbom['watched'] > 0 ? 1 : 0;
            $counts['unknown'] += $sbom['unknown'] > 0 ? 1 : 0;
            foreach ($sbom['licenses'] as $license) {
                $licenses[$license['text']] ??= ['components' => 0, 'images' => 0] + $license;
                $licenses[$license['text']]['components'] += $license['count'];
                $licenses[$license['text']]['images']++;
            }
            if (
                ($filter === self::FILTER_WATCHED && $sbom['watched'] === 0)
                || ($filter === self::FILTER_UNKNOWN && $sbom['unknown'] === 0)
            ) {
                continue;
            }
            $sboms[] = $sbom;
        }
        usort($sboms, static fn (array $a, array $b): int
            => [$b['watched'], $b['unknown'], $a['name']] <=> [$a['watched'], $a['unknown'], $b['name']]);
        $licenses = array_values($licenses);
        self::sortLicenses($licenses, 'components');

        return [
            'sboms'          => $sboms,
            'licenses'       => array_slice($licenses, 0, self::MAX_LICENSES),
            'licenses_total' => count($licenses),
            'counts'         => $counts,
        ];
    }

    /**
     * Composants d'un SBOM visible, filtrés et paginés ; null s'il n'est pas lisible. Une seule ligne de
     * la base est lue, quel que soit le nombre de composants.
     *
     * @return array{sbom: array<string, mixed>, components: list<array<string, mixed>>, found: int,
     *     page: int, pages: int}|null
     */
    public static function detail(int $id, string $filter = '', string $search = '', int $page = 1): ?array
    {
        $item = new self();
        if ($id <= 0 || !$item->can($id, READ)) {
            return null;
        }
        $sbom = self::present($item->fields, LicenseSettings::get(), false);
        $components = json_decode((string) ($item->fields['components'] ?? ''), true);
        $found = [];
        foreach (is_array($components) ? $components : [] as [$name, $version, $type, $index]) {
            $license = $sbom['licenses'][$index] ?? null;
            if (
                ($filter === self::FILTER_WATCHED && ($license['level'] ?? '') === '')
                || ($filter === self::FILTER_UNKNOWN && $license !== null)
                || ($search !== '' && mb_stripos($name . "\n" . ($license['text'] ?? ''), $search) === false)
            ) {
                continue;
            }
            $found[] = ['name' => $name, 'version' => $version, 'type' => $type, 'license' => $license];
        }
        $pages = max(1, (int) ceil(count($found) / self::PAGE_SIZE));
        $page = min(max(1, $page), $pages);

        return [
            'sbom'       => $sbom,
            'components' => array_slice($found, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE),
            'found'      => count($found),
            'page'       => $page,
            'pages'      => $pages,
        ];
    }

    /**
     * Carte « Licences » de l'onglet Versions d'un service, null sans SBOM rattaché.
     *
     * @return array<string, mixed>|null
     */
    public static function forService(Service $service): ?array
    {
        if ((string) $service->fields['image'] === '') {
            return null;
        }
        $rows = self::visible(['image_key' => WudMapper::referenceKey((string) $service->fields['image'])]);
        $link = ImageScan::link($rows, [$service->getID() => $service->fields])[$service->getID()] ?? null;
        foreach ($rows as $row) {
            if ($link !== null && (int) $row['id'] === $link['scan']) {
                return self::present($row, LicenseSettings::get()) + [
                    'method_label' => ImageScan::methodLabels()[$link['method']] ?? '',
                ];
            }
        }

        return null;
    }

    /**
     * SBOM rattaché à chaque service actif visible (API de lecture, A.5.32), sans les composants.
     *
     * @return list<array{service: array<string, mixed>, sbom: array<string, mixed>|null}>
     */
    public static function byService(): array
    {
        $rows = [];
        foreach (self::visible() as $row) {
            $rows[(int) $row['id']] = $row;
        }
        $services = self::services();
        $links = ImageScan::link(array_values($rows), $services);
        $watched = LicenseSettings::get();
        $cache = [];
        $result = [];
        foreach ($services as $id => $service) {
            $sbomId = $links[$id]['scan'] ?? 0;
            $result[] = [
                'service' => $service,
                'sbom'    => $sbomId > 0 ? $cache[$sbomId] ??= self::present($rows[$sbomId], $watched) : null,
            ];
        }

        return $result;
    }

    /**
     * SBOM prêt à afficher : licences avec leur niveau, compteurs.
     *
     * @param array<string, mixed> $row
     * @param list<string> $watched
     * @param bool $sorted Licences surveillées d'abord ; faux : ordre du SBOM, celui des composants.
     * @return array<string, mixed>
     */
    private static function present(array $row, array $watched, bool $sorted = true): array
    {
        $levels = array_fill_keys(LicenseExpression::LEVELS, 0);
        $licenses = [];
        $decoded = json_decode((string) ($row['licenses'] ?? ''), true);
        foreach (is_array($decoded) ? $decoded : [] as $license) {
            $level = LicenseExpression::level($license, $watched);
            if ($level !== LicenseExpression::NONE) {
                $levels[$level] += (int) $license['count'];
            }
            $licenses[] = [
                'text'      => (string) $license['text'],
                'names'     => implode(', ', $license['names']),
                'origin'    => (string) $license['origin'],
                'count'     => (int) $license['count'],
                'level'     => $level,
                'info'      => self::levelInfos()[$level] ?? null,
                'free_text' => LicenseExpression::isFreeText($license),
            ];
        }
        if ($sorted) {
            self::sortLicenses($licenses, 'count');
        }
        $digest = (string) $row['digest'];

        return [
            'id'           => (int) $row['id'],
            'name'         => (string) $row['name'],
            'digest'       => $digest,
            'digest_short' => $digest !== '' ? substr($digest, 0, 19) : '',
            'format'       => trim(
                (self::formatLabels()[(string) $row['format']] ?? '') . ' ' . $row['format_version']
            ),
            'tool'         => (string) $row['tool'],
            'date'         => (string) ($row['sbom_date'] ?? ''),
            'total'        => (int) $row['total'],
            'unknown'      => (int) $row['unknown'],
            'truncated'    => (bool) $row['is_truncated'],
            'filename'     => (string) $row['filename'],
            'from_harbor'  => (int) $row['plugin_dockerinventory_connections_id'] > 0,
            'licenses'     => $licenses,
            'levels'       => $levels,
            'watched'      => array_sum($levels),
            'url'          => self::getPageURL(true, ['id' => (int) $row['id']]),
        ];
    }

    /**
     * Surveillées d'abord, puis les plus fréquentes.
     *
     * @param list<array<string, mixed>> $licenses
     */
    private static function sortLicenses(array &$licenses, string $count): void
    {
        $order = array_flip([...LicenseExpression::LEVELS, LicenseExpression::NONE]);
        usort($licenses, static fn (array $a, array $b): int
            => [$order[$a['level']], -$a[$count], $a['text']] <=> [$order[$b['level']], -$b[$count], $b['text']]);
    }

    /**
     * SBOM des entités actives, sans leurs composants.
     *
     * @param array<string, mixed> $where
     * @return list<array<string, mixed>>
     */
    private static function visible(array $where = []): array
    {
        global $DB;

        $table = self::getTable();

        return array_values(iterator_to_array($DB->request([
            'SELECT' => self::LIST_COLUMNS,
            'FROM'   => $table,
            'WHERE'  => $where + (new DbUtils())->getEntitiesRestrictCriteria($table, '', '', true),
            'ORDER'  => ['name', 'id'],
        ])));
    }

    /**
     * Services actifs avec une image, dans les entités actives.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function services(): array
    {
        global $DB;

        $services = [];
        $rows = $DB->request([
            'SELECT' => ['id', 'name', 'stack_name', 'image', 'tag', 'digest', 'entities_id'],
            'FROM'   => Service::getTable(),
            'WHERE'  => ['is_retired' => 0, ['NOT' => ['image' => '']]]
                + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true),
            'ORDER'  => ['stack_name', 'name'],
        ]);
        foreach ($rows as $row) {
            $services[(int) $row['id']] = $row;
        }

        return $services;
    }
}

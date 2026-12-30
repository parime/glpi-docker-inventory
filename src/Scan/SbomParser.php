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

namespace GlpiPlugin\Dockerinventory\Scan;

use GlpiPlugin\Dockerinventory\License\LicenseExpression;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;

/**
 * Lecture d'un SBOM d'image (#77) : composants et licences, tels que le fichier les donne. Fonctions
 * pures, sans GLPI ni réseau.
 *
 * Formats, d'après leurs spécifications :
 * - SPDX 2.x en JSON : https://spdx.github.io/spdx-spec/v2.3/ et
 *   https://github.com/spdx/spdx-spec/blob/support/2.3/schemas/spdx-schema.json ; licence conclue
 *   (licenseConcluded), sinon déclarée (licenseDeclared) ; NOASSERTION et NONE : licence inconnue ;
 * - CycloneDX 1.x en JSON : https://cyclonedx.org/docs/1.6/json/ et
 *   https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json ; « licenses » :
 *   une expression, ou une liste d'identifiants SPDX et de noms.
 * SPDX 3 (JSON-LD), SPDX tag-value et CycloneDX XML sont refusés avec un message.
 *
 * Image décrite : la référence saisie, sinon l'adresse de paquet « pkg:oci/... » du composant racine
 * (https://github.com/package-url/purl-spec/blob/main/types/oci-definition.json), sinon son nom.
 *
 * @phpstan-import-type License from LicenseExpression
 * @phpstan-type CountedLicense array{text: string, items: list<string>, names: array<string, string>,
 *     origin: string, count: int}
 * @phpstan-type Component array{0: string, 1: string, 2: string, 3: int}
 * @phpstan-type Sbom array{format: string, format_version: string, image: string, tag: string,
 *     digest: string, tool: string, sbom_date: string|null, licenses: list<CountedLicense>,
 *     components: list<Component>, total: int, unknown: int, truncated: bool}
 */
final class SbomParser
{
    use ReportDecodeTrait;
    use ReportValuesTrait;

    public const FORMAT_SPDX = 'spdx';
    public const FORMAT_CYCLONEDX = 'cyclonedx';

    public const MAX_BYTES = ScanReportParser::MAX_BYTES;
    public const MAX_DEPTH = 64;

    /** Composants gardés en détail ; au-delà, ils comptent encore dans les totaux et les licences. */
    public const MAX_COMPONENTS = 20000;

    /** Licences distinctes au plus : au-delà, le fichier est refusé. */
    public const MAX_LICENSES = 5000;

    private const NAME_MAX = 255;
    private const VERSION_MAX = 100;
    private const LICENSE_MAX = 1000;

    /** Éléments qui ne sont pas des composants logiciels (types CycloneDX, SPDX en minuscules). */
    private const IGNORED_TYPES = ['file', 'data', 'cryptographic-asset'];

    /**
     * @return Sbom
     * @throws ScanReportException
     */
    public static function parse(string $content, string $reference = ''): array
    {
        $data = self::decode($content);
        if (!is_array($data)) {
            throw new ScanReportException(ScanReportException::UNKNOWN_FORMAT);
        }
        $spdxVersion = self::str($data['spdxVersion'] ?? null, 16);
        if (preg_match('/^SPDX-2\.\d+$/', $spdxVersion) === 1) {
            $sbom = self::spdx($data, substr($spdxVersion, 5));
        } elseif (($data['bomFormat'] ?? null) === 'CycloneDX') {
            $sbom = self::cycloneDx($data);
        } else {
            throw new ScanReportException(ScanReportException::UNKNOWN_FORMAT);
        }
        if (trim($reference) !== '') {
            $given = ScanReportParser::splitReference($reference);
            // Empreinte du fichier gardée si la personne n'en donne pas et qu'il s'agit de la même image.
            if (
                $given['digest'] === '' && $given['image'] !== ''
                && WudMapper::referenceKey($given['image']) === WudMapper::referenceKey($sbom['image'])
            ) {
                $given['digest'] = $sbom['digest'];
            }
            $sbom = $given + $sbom;
        }
        if ($sbom['image'] === '') {
            throw new ScanReportException(ScanReportException::NO_IMAGE);
        }

        return $sbom;
    }

    /**
     * @param array<mixed> $data
     * @return Sbom
     */
    private static function spdx(array $data, string $version): array
    {
        $names = [];
        foreach (self::arr($data['hasExtractedLicensingInfos'] ?? null) as $info) {
            $id = self::str(self::arr($info)['licenseId'] ?? null, self::NAME_MAX);
            $name = self::str(self::arr($info)['name'] ?? null, self::NAME_MAX);
            if ($id !== '' && $name !== '' && $name !== 'NOASSERTION') {
                $names[$id] = $name;
            }
        }
        $described = self::described($data);
        $root = ['image' => '', 'tag' => '', 'digest' => ''];
        $rows = [];
        foreach (self::arr($data['packages'] ?? null) as $package) {
            $package = self::arr($package);
            $id = self::str($package['SPDXID'] ?? null, self::NAME_MAX);
            $name = self::str($package['name'] ?? null, self::NAME_MAX);
            $type = strtolower(self::str($package['primaryPackagePurpose'] ?? null, 32));
            $packageVersion = self::str($package['versionInfo'] ?? null, self::VERSION_MAX);
            $purl = '';
            foreach (self::arr($package['externalRefs'] ?? null) as $ref) {
                if (self::str(self::arr($ref)['referenceType'] ?? null, 32) === 'purl') {
                    $purl = self::str($ref['referenceLocator'] ?? null, 2000);
                }
            }
            if (isset($described[$id]) && ($type === 'container' || self::isImagePurl($purl))) {
                $root = $root['image'] === '' ? self::image($purl, $name, $packageVersion) : $root;
                continue;
            }
            if ($name === '' || in_array($type, self::IGNORED_TYPES, true)) {
                continue;
            }
            $license = null;
            foreach (
                [
                    LicenseExpression::ORIGIN_CONCLUDED => $package['licenseConcluded'] ?? null,
                    LicenseExpression::ORIGIN_DECLARED  => $package['licenseDeclared'] ?? null,
                ] as $origin => $value
            ) {
                $license ??= self::license([self::str($value, self::LICENSE_MAX)], $origin, $names);
            }
            $rows[] = [$name, $packageVersion, $type, $license];
        }
        $creation = self::arr($data['creationInfo'] ?? null);
        $tool = '';
        foreach (self::arr($creation['creators'] ?? null) as $creator) {
            $creator = self::str($creator, 80);
            if ($tool === '' && str_starts_with($creator, 'Tool: ')) {
                $tool = mb_substr(substr($creator, 6), 0, 64);
            }
        }

        return self::summary($rows) + $root + [
            'format'         => self::FORMAT_SPDX,
            'format_version' => $version,
            'tool'           => $tool,
            'sbom_date'      => self::date($creation['created'] ?? null),
        ];
    }

    /**
     * Identifiants des éléments que le document SPDX décrit.
     *
     * @param array<mixed> $data
     * @return array<string, true>
     */
    private static function described(array $data): array
    {
        $ids = [];
        // Champ déprécié, encore écrit par des outils.
        foreach (self::arr($data['documentDescribes'] ?? null) as $id) {
            $ids[self::str($id, self::NAME_MAX)] = true;
        }
        foreach (self::arr($data['relationships'] ?? null) as $relation) {
            $relation = self::arr($relation);
            $from = self::str($relation['spdxElementId'] ?? null, self::NAME_MAX);
            $to = self::str($relation['relatedSpdxElement'] ?? null, self::NAME_MAX);
            $type = $relation['relationshipType'] ?? null;
            if ($type === 'DESCRIBES' && $from === 'SPDXRef-DOCUMENT') {
                $ids[$to] = true;
            } elseif ($type === 'DESCRIBED_BY' && $to === 'SPDXRef-DOCUMENT') {
                $ids[$from] = true;
            }
        }

        return $ids;
    }

    /**
     * @param array<mixed> $data
     * @return Sbom
     */
    private static function cycloneDx(array $data): array
    {
        $metadata = self::arr($data['metadata'] ?? null);
        $main = self::arr($metadata['component'] ?? null);
        $purl = self::str($main['purl'] ?? null, 2000);
        $root = ($main['type'] ?? null) === 'container' || self::isImagePurl($purl)
            ? self::image(
                $purl,
                self::str($main['name'] ?? null, self::NAME_MAX),
                self::str($main['version'] ?? null, self::VERSION_MAX)
            )
            : ['image' => '', 'tag' => '', 'digest' => ''];
        $rows = [];
        // Composants imbriqués parcourus sans récursion ; ordre du fichier gardé à chaque niveau.
        $queue = [self::arr($data['components'] ?? null), self::arr($main['components'] ?? null)];
        for ($i = 0; $i < count($queue); $i++) {
            foreach ($queue[$i] as $component) {
                $component = self::arr($component);
                if (self::arr($component['components'] ?? null) !== []) {
                    $queue[] = $component['components'];
                }
                $name = self::str($component['name'] ?? null, self::NAME_MAX);
                $group = self::str($component['group'] ?? null, self::NAME_MAX);
                $type = strtolower(self::str($component['type'] ?? null, 32));
                if ($name === '' || in_array($type, self::IGNORED_TYPES, true)) {
                    continue;
                }
                $rows[] = [
                    mb_substr($group !== '' ? $group . '/' . $name : $name, 0, self::NAME_MAX),
                    self::str($component['version'] ?? null, self::VERSION_MAX),
                    $type,
                    self::cycloneDxLicense($component['licenses'] ?? null),
                ];
            }
        }

        return self::summary($rows) + $root + [
            'format'         => self::FORMAT_CYCLONEDX,
            'format_version' => self::str($data['specVersion'] ?? null, 16),
            'tool'           => self::cycloneDxTool($metadata['tools'] ?? null),
            'sbom_date'      => self::date($metadata['timestamp'] ?? null),
        ];
    }

    /**
     * Licences conclues si le fichier en donne, sinon toutes les autres.
     *
     * @return License|null
     */
    private static function cycloneDxLicense(mixed $licenses): ?array
    {
        $byOrigin = [];
        foreach (self::arr($licenses) as $choice) {
            $choice = self::arr($choice);
            $license = self::arr($choice['license'] ?? null);
            $text = self::str($choice['expression'] ?? $license['id'] ?? $license['name'] ?? null, self::LICENSE_MAX);
            $origin = $choice['acknowledgement'] ?? $license['acknowledgement'] ?? '';
            $byOrigin[in_array($origin, ['concluded', 'declared'], true) ? $origin : ''][] = $text;
        }

        return self::license($byOrigin[LicenseExpression::ORIGIN_CONCLUDED] ?? [], LicenseExpression::ORIGIN_CONCLUDED)
            ?? self::license(
                array_merge($byOrigin[LicenseExpression::ORIGIN_DECLARED] ?? [], $byOrigin[''] ?? []),
                isset($byOrigin['']) ? '' : LicenseExpression::ORIGIN_DECLARED
            );
    }

    /**
     * « metadata.tools » : objet {components: [...]} depuis CycloneDX 1.5, liste avant.
     */
    private static function cycloneDxTool(mixed $tools): string
    {
        $tools = self::arr($tools);
        $list = array_is_list($tools) ? $tools : self::arr($tools['components'] ?? null);
        $tool = self::arr($list[0] ?? null);

        return trim(self::str($tool['name'] ?? null, 48) . ' ' . self::str($tool['version'] ?? null, 15));
    }

    /**
     * @param list<string> $texts
     * @param array<string, string> $names
     * @return License|null Null : licence inconnue.
     */
    private static function license(array $texts, string $origin, array $names = []): ?array
    {
        $items = array_values(array_unique(array_filter(
            $texts,
            static fn (string $text): bool => !in_array($text, ['', 'NOASSERTION', 'NONE'], true)
        )));
        if ($items === []) {
            return null;
        }
        $used = [];
        foreach ($names === [] ? [] : $items as $item) {
            preg_match_all('/LicenseRef-[A-Za-z0-9.-]+/', $item, $matches);
            foreach ($matches[0] as $id) {
                if (isset($names[$id])) {
                    $used[$id] = $names[$id];
                }
            }
        }

        return ['text' => implode(' ; ', $items), 'items' => $items, 'names' => $used, 'origin' => $origin];
    }

    /**
     * Compteurs, licences distinctes et composants, sans doublon (un même paquet installé à plusieurs
     * endroits compte une fois).
     *
     * @param list<array{0: string, 1: string, 2: string, 3: License|null}> $rows
     * @return array{licenses: list<CountedLicense>, components: list<Component>, total: int,
     *     unknown: int, truncated: bool}
     */
    private static function summary(array $rows): array
    {
        $licenses = [];
        $indexes = [];
        $components = [];
        $seen = [];
        $unknown = 0;
        foreach ($rows as [$name, $version, $type, $license]) {
            $index = -1;
            if ($license !== null) {
                $key = $license['origin'] . "\n" . $license['text'];
                $index = $indexes[$key] ??= count($indexes);
                if ($index >= self::MAX_LICENSES) {
                    throw new ScanReportException(ScanReportException::TOO_MANY);
                }
                $licenses[$index] ??= $license + ['count' => 0];
            }
            $row = implode("\n", [$name, $version, $type, $index]);
            if (isset($seen[$row])) {
                continue;
            }
            $seen[$row] = true;
            if ($index >= 0) {
                $licenses[$index]['count']++;
            } else {
                $unknown++;
            }
            if (count($components) < self::MAX_COMPONENTS) {
                $components[] = [$name, $version, $type, $index];
            }
        }

        return [
            'licenses'   => array_values($licenses),
            'components' => $components,
            'total'      => count($seen),
            'unknown'    => $unknown,
            'truncated'  => count($seen) > count($components),
        ];
    }

    private static function isImagePurl(string $purl): bool
    {
        return preg_match('#^pkg:(oci|docker)/#i', $purl) === 1;
    }

    /**
     * Image du composant racine : adresse « pkg:oci/nom@empreinte?repository_url=...&tag=... » ou
     * « pkg:docker/espace/nom@tag », puis nom et version.
     *
     * @return array{image: string, tag: string, digest: string}
     */
    private static function image(string $purl, string $name, string $version): array
    {
        $image = ScanReportParser::splitReference($name);
        if (self::isImagePurl($purl)) {
            $parts = explode('?', explode('#', $purl)[0], 2);
            parse_str($parts[1] ?? '', $query);
            $isOci = strncasecmp($parts[0], 'pkg:oci/', 8) === 0;
            $path = explode('@', substr($parts[0], $isOci ? 8 : 11), 2);
            $url = is_string($query['repository_url'] ?? null) ? $query['repository_url'] : '';
            $url = rtrim((string) preg_replace('#^[a-z]+://#i', '', $url), '/');
            if (!$isOci) {
                // « repository_url » : registre seul ; le chemin complet est dans l'adresse de paquet.
                $url = ltrim($url . '/' . rawurldecode($path[0]), '/');
            }
            $image['image'] = ScanReportParser::splitReference($url)['image'] ?: $image['image'];
            $tag = is_string($query['tag'] ?? null) ? $query['tag'] : '';
            $image['tag'] = ScanReportParser::splitReference('x:' . $tag)['tag'] ?: $image['tag'];
            if (isset($path[1])) {
                $version = rawurldecode($path[1]);
                // pkg:docker : l'empreinte est l'identifiant local de l'image, pas celle du registre.
                $version = !$isOci && str_starts_with($version, 'sha256:') ? '' : $version;
            }
        }
        $digest = ScanReportParser::splitReference('x@' . $version)['digest'];
        if ($digest !== '') {
            $image['digest'] = $image['digest'] ?: $digest;
        } elseif ($image['tag'] === '') {
            $image['tag'] = ScanReportParser::splitReference('x:' . $version)['tag'];
        }

        return $image;
    }
}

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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Scan\SbomParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use GlpiPlugin\Dockerinventory\Scan\UploadedReport;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Lecture des SBOM SPDX et CycloneDX (#77), sur des fichiers fictifs bâtis d'après les schémas officiels.
 */
final class SbomParserTest extends TestCase
{
    private static function fixture(string $name): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/sbom/' . $name);
    }

    /**
     * Composants « nom => texte de la licence », null sans licence.
     *
     * @param array<string, mixed> $sbom
     * @return array<string, string|null>
     */
    private static function licenses(array $sbom): array
    {
        $result = [];
        foreach ($sbom['components'] as [$name, , , $index]) {
            $result[$name] = $sbom['licenses'][$index]['text'] ?? null;
        }

        return $result;
    }

    public function testSpdx(): void
    {
        $sbom = SbomParser::parse(self::fixture('web.spdx.json'));

        $this->assertSame(
            ['registre.exemple.test/boutique/web', '2.4.1', 'sha256:' . str_repeat('a', 64)],
            [$sbom['image'], $sbom['tag'], $sbom['digest']]
        );
        $this->assertSame(['spdx', '2.3', 'trivy-0.57.0'], [$sbom['format'], $sbom['format_version'], $sbom['tool']]);
        $this->assertNotNull($sbom['sbom_date']);
        // Conclue avant déclarée ; NOASSERTION et NONE : inconnue ; image elle-même et fichiers exclus.
        $this->assertSame([
            'openssl'        => 'Apache-2.0',
            'rapport-pdf'    => 'MIT AND AGPL-3.0-or-later',
            'double-licence' => '(AGPL-3.0-only OR MIT) AND BSD-3-Clause',
            'sans-licence'   => null,
            'outil-maison'   => 'LicenseRef-maison',
        ], self::licenses($sbom));
        $this->assertSame([5, 1, false], [$sbom['total'], $sbom['unknown'], $sbom['truncated']]);
        $this->assertSame(['concluded', 'declared'], [$sbom['licenses'][0]['origin'], $sbom['licenses'][1]['origin']]);
        // Doublon (même paquet à deux endroits) compté une fois ; nom des licences propres au document.
        $this->assertSame(1, $sbom['licenses'][0]['count']);
        $this->assertSame(['LicenseRef-maison' => 'Licence maison AGPL-like'], $sbom['licenses'][3]['names']);
    }

    public function testCycloneDx(): void
    {
        $sbom = SbomParser::parse(self::fixture('api.cdx.json'));

        $this->assertSame(
            ['registre.exemple.test/boutique/api', '1.9.0', 'sha256:' . str_repeat('b', 64)],
            [$sbom['image'], $sbom['tag'], $sbom['digest']]
        );
        $this->assertSame(['cyclonedx', '1.6', 'syft 1.18.0'], [
            $sbom['format'], $sbom['format_version'], $sbom['tool'],
        ]);
        $this->assertSame([
            'org.exemple/noyau' => 'Apache-2.0',
            'plusieurs'         => 'MIT ; AGPL-3.0-only',
            'conclue'           => 'BSD-2-Clause',
            'texte-libre'       => 'Voir AGPL-3.0, fichier COPYING',
            'inconnue'          => null,
            'vide'              => null,
            'greffon'           => 'AGPL-3.0-only WITH Classpath-exception-2.0',
        ], self::licenses($sbom));
        $this->assertSame([7, 2], [$sbom['total'], $sbom['unknown']]);
    }

    public function testReferenceOverridesTheFile(): void
    {
        $same = SbomParser::parse(self::fixture('web.spdx.json'), 'registre.exemple.test/boutique/web:stable');
        $this->assertSame(['stable', 'sha256:' . str_repeat('a', 64)], [$same['tag'], $same['digest']]);
        // Autre image : l'empreinte du fichier ne la concerne pas.
        $other = SbomParser::parse(self::fixture('web.spdx.json'), 'nginx:1.27');
        $this->assertSame(['nginx', '1.27', ''], [$other['image'], $other['tag'], $other['digest']]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array{string, string, string}}>
     */
    public static function images(): iterable
    {
        $digest = 'sha256:' . str_repeat('c', 64);
        $encoded = rawurlencode($digest);
        yield 'purl OCI avec adresse' => [
            ['type' => 'container', 'name' => 'x', 'purl' => 'pkg:oci/web@' . $encoded
                . '?repository_url=index.docker.io%2Flibrary%2Fweb&tag=1.2'],
            ['index.docker.io/library/web', '1.2', $digest],
        ];
        yield 'purl OCI sans adresse : nom du composant' => [
            ['name' => 'exemple.test/a/web:3', 'purl' => 'pkg:oci/web@' . $encoded],
            ['exemple.test/a/web', '3', $digest],
        ];
        yield 'purl Docker et son registre' => [
            ['name' => 'x', 'purl' => 'pkg:docker/client/web@2.0?repository_url=gcr.io'],
            ['gcr.io/client/web', '2.0', ''],
        ];
        // Empreinte locale de l'image, sans rapport avec celle du registre.
        yield 'purl Docker et empreinte locale' => [
            ['name' => 'x', 'version' => '9', 'purl' => 'pkg:docker/web@' . $encoded], ['web', '', ''],
        ];
        yield 'nom et version' => [
            ['type' => 'container', 'name' => 'web', 'version' => '1.27'], ['web', '1.27', ''],
        ];
    }

    /**
     * @param array<string, mixed> $component
     * @param array{string, string, string} $expected
     */
    #[DataProvider('images')]
    public function testImageOfTheRootComponent(array $component, array $expected): void
    {
        $sbom = SbomParser::parse((string) json_encode([
            'bomFormat' => 'CycloneDX', 'specVersion' => '1.4',
            'metadata' => ['tools' => [['name' => 'outil', 'version' => '1']], 'component' => $component],
        ]));
        $this->assertSame($expected, [$sbom['image'], $sbom['tag'], $sbom['digest']]);
        $this->assertSame(['outil 1', 0, []], [$sbom['tool'], $sbom['total'], $sbom['components']]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function refused(): iterable
    {
        yield 'vide' => ['', ScanReportException::EMPTY];
        yield 'pas du JSON (SPDX tag-value)' => ["SPDXVersion: SPDX-2.3\n", ScanReportException::INVALID_JSON];
        yield 'SPDX 3 (JSON-LD)' => [
            '{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}',
            ScanReportException::UNKNOWN_FORMAT,
        ];
        yield 'scalaire' => ['12', ScanReportException::UNKNOWN_FORMAT];
        yield 'autre rapport' => ['{"SchemaVersion": 2, "Results": []}', ScanReportException::UNKNOWN_FORMAT];
        yield 'application sans image' => [
            '{"bomFormat": "CycloneDX", "metadata": {"component": {"type": "application", "name": "web"}}}',
            ScanReportException::NO_IMAGE,
        ];
        yield 'SPDX sans image' => [
            '{"spdxVersion": "SPDX-2.2", "packages": [1, null]}', ScanReportException::NO_IMAGE,
        ];
        yield 'trop imbriqué' => [str_repeat('[', 100) . str_repeat(']', 100), ScanReportException::TOO_DEEP];
    }

    #[DataProvider('refused')]
    public function testRefusedFiles(string $content, string $reason): void
    {
        try {
            SbomParser::parse($content);
            $this->fail('refus attendu');
        } catch (ScanReportException $e) {
            $this->assertSame($reason, $e->reason);
        }
    }

    public function testWrongTypesAreIgnored(): void
    {
        $sbom = SbomParser::parse((string) json_encode([
            'spdxVersion' => 'SPDX-2.3', 'creationInfo' => 'x', 'relationships' => [3], 'documentDescribes' => ['r'],
            'packages' => [
                ['SPDXID' => 'r', 'name' => 'web:1', 'primaryPackagePurpose' => 'CONTAINER'],
                ['name' => ['a']],
                ['name' => "a\nb", 'versionInfo' => 3, 'licenseConcluded' => ['MIT'], 'externalRefs' => 'x'],
            ],
        ]));
        $this->assertSame([['a b', '3', '', -1]], $sbom['components']);
        $this->assertSame(['web', '1', null], [$sbom['image'], $sbom['tag'], $sbom['sbom_date']]);
    }

    /**
     * Gros SBOM : tout est compté, le détail est borné.
     */
    public function testLargeSbomIsCountedInFull(): void
    {
        $components = [];
        for ($i = 0; $i < SbomParser::MAX_COMPONENTS + 5; $i++) {
            $components[] = ['type' => 'library', 'name' => 'p' . $i, 'licenses' => [['license' => ['id' => 'MIT']]]];
        }
        $encode = static fn (array $list): string
            => (string) json_encode(['bomFormat' => 'CycloneDX', 'components' => $list]);
        $sbom = SbomParser::parse($encode($components), 'web:1');
        $this->assertCount(SbomParser::MAX_COMPONENTS, $sbom['components']);
        $this->assertSame([SbomParser::MAX_COMPONENTS + 5, true], [$sbom['total'], $sbom['truncated']]);
        $this->assertSame(SbomParser::MAX_COMPONENTS + 5, $sbom['licenses'][0]['count']);

        foreach ($components as $i => $component) {
            $components[$i]['licenses'] = [['license' => ['name' => 'licence ' . $i]]];
        }
        $this->expectExceptionMessage(ScanReportException::TOO_MANY);
        SbomParser::parse($encode($components), 'web:1');
    }

    public function testUploadErrors(): void
    {
        foreach (
            [
                [null, ScanReportException::EMPTY],
                [['error' => UPLOAD_ERR_INI_SIZE], ScanReportException::TOO_LARGE],
                // Chemin qui n'est pas un fichier envoyé : jamais lu.
                [['error' => UPLOAD_ERR_OK, 'tmp_name' => __FILE__], ScanReportException::EMPTY],
                [['error' => UPLOAD_ERR_OK, 'tmp_name' => ['x']], ScanReportException::EMPTY],
            ] as [$file, $reason]
        ) {
            try {
                UploadedReport::read($file, 10);
                $this->fail('refus attendu');
            } catch (ScanReportException $e) {
                $this->assertSame($reason, $e->reason);
            }
        }
    }
}

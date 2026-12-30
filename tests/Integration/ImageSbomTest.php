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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

use GlpiPlugin\Dockerinventory\Api\Evidence;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ImageSbom;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Service;
use PHPUnit\Framework\TestCase;

/**
 * Licences des composants des images (#77) : import de SBOM fictifs, rattachement aux services, liste à
 * surveiller, écrans, droits, entités, échappement et preuve A.5.32.
 */
final class ImageSbomTest extends TestCase
{
    use PageTrait;

    private const XSS = '<script>alert("sbom")</script>';

    private int $entity = 0;

    private int $connection = 0;

    private int $service = 0;

    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(4));
        $this->trackSession();
        LicenseSettings::uninstall();
        $this->entity = (int) (new \Entity())->add(['name' => 'PHPUnit SBOM ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities($this->entity, true);
        $this->connection = (int) (new Connection())->add([
            'name'        => 'portainer-sbom-' . $suffix,
            'entities_id' => $this->entity,
            'is_active'   => 0,
            'url'         => 'https://portainer-sbom.exemple.test:9443',
            'api_key'     => 'cle-' . 'fictive',
        ]);
        $this->service = (int) (new Service())->add([
            'name'                                  => 'web-' . $suffix,
            'service_uid'                           => 'web-' . $suffix,
            'entities_id'                           => $this->entity,
            'plugin_dockerinventory_connections_id' => $this->connection,
            'stack_name'                            => 'boutique',
            'image'                                 => 'registre.exemple.test/boutique/web',
            'tag'                                   => '2.4.1',
            'digest'                                => 'sha256:' . str_repeat('a', 64),
        ]);
    }

    protected function tearDown(): void
    {
        global $DB;

        $DB->delete(ImageSbom::getTable(), ['entities_id' => $this->entity]);
        $DB->delete(Service::getTable(), ['id' => $this->service]);
        LicenseSettings::uninstall();
        \Session::changeActiveEntities(0, true);
        (new Connection())->delete(['id' => $this->connection], true);
        (new \Entity())->delete(['id' => $this->entity], true);
        $this->untrackSession();
    }

    private static function fixture(string $name): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/fixtures/sbom/' . $name);
    }

    private function import(string $name): int
    {
        $result = ImageSbom::import(self::fixture($name), '../../' . $name);
        $this->assertTrue($result['ok'], $result['message']);

        return $result['id'];
    }

    public function testImportLinksServicesAndFlagsWatchedLicenses(): void
    {
        $web = $this->import('web.spdx.json');
        $api = $this->import('api.cdx.json');
        // Même image, tag et empreinte : remplacé, pas ajouté.
        $this->assertSame($web, $this->import('web.spdx.json'));
        $this->assertSame(2, countElementsInTable(ImageSbom::getTable(), ['entities_id' => $this->entity]));
        $stored = new ImageSbom();
        $this->assertTrue($stored->getFromDB($web));
        $this->assertSame('web.spdx.json', $stored->fields['filename']);

        $data = ImageSbom::overview();
        $this->assertSame(
            ['images' => 2, 'watched' => 2, 'unknown' => 2, 'services' => 1, 'covered' => 1],
            $data['counts']
        );
        $rows = array_column($data['sboms'], null, 'id');
        $this->assertSame(['applies' => 1, 'unclear' => 0, 'choice' => 1], $rows[$web]['levels']);
        $this->assertSame(['applies' => 1, 'unclear' => 2, 'choice' => 0], $rows[$api]['levels']);
        $this->assertTrue($rows[$web]['services'][0]['exact']);
        $this->assertSame([], $rows[$api]['services']);
        $this->assertSame('applies', $data['licenses'][0]['level']);

        $service = new Service();
        $service->getFromDB($this->service);
        $this->assertSame($web, ImageSbom::forService($service)['id'] ?? 0);
        $tab = self::rendered(static fn () => ImageVersion::displayTabContentForItem($service));
        $this->assertStringContainsString('data-dockerinventory-sbom="' . $web . '"', $tab);
        $service->fields['image'] = '';
        $this->assertNull(ImageSbom::forService($service));
        $service->fields['image'] = 'autre';
        $this->assertNull(ImageSbom::forService($service));

        $evidence = Evidence::imageLicenses();
        $this->assertNotNull($evidence);
        $this->assertSame([1, 0, 1, 1], [
            $evidence['active_services'], $evidence['without_sbom'], $evidence['with_unknown'],
            $evidence['services_total'],
        ]);
        $this->assertSame($this->entity, $evidence['services'][0]['entities_id']);
        $this->assertContains('MIT AND AGPL-3.0-or-later', $evidence['services'][0]['licenses']);

        // Liste choisie par la personne : elle remplace celle par défaut ; vide, rien n'est signalé.
        $this->assertTrue(LicenseSettings::save("Licence maison*\nOpenSSL"));
        $this->assertSame(1, ImageSbom::overview()['counts']['watched']);
        $this->assertFalse(LicenseSettings::save('***'));
        $this->assertTrue(LicenseSettings::save(''));
        $this->assertSame([], LicenseSettings::get());
        $this->assertSame([], ImageSbom::overview(ImageSbom::FILTER_WATCHED)['sboms']);
        $this->assertCount(2, ImageSbom::overview(ImageSbom::FILTER_UNKNOWN)['sboms']);
        $this->assertSame(0, Evidence::imageLicenses()['services_total'] ?? null);
    }

    public function testComponentsAreFilteredAndPaged(): void
    {
        $web = $this->import('web.spdx.json');
        $names = static fn (?array $detail): array => array_column($detail['components'] ?? [], 'name');
        $this->assertCount(5, $names(ImageSbom::detail($web)));
        $this->assertSame(['sans-licence'], $names(ImageSbom::detail($web, ImageSbom::FILTER_UNKNOWN)));
        $this->assertSame(['rapport-pdf', 'double-licence'], $names(ImageSbom::detail($web, 'watched')));
        $this->assertSame(['openssl'], $names(ImageSbom::detail($web, '', 'APACHE')));
        $this->assertNull(ImageSbom::detail(0));

        $components = [];
        for ($i = 0; $i < 3 * ImageSbom::PAGE_SIZE + 1; $i++) {
            $components[] = ['type' => 'library', 'name' => sprintf('paquet-%04d', $i)];
        }
        $result = ImageSbom::import(
            (string) json_encode(['bomFormat' => 'CycloneDX', 'components' => $components]),
            'gros.json',
            'gros:1'
        );
        $last = ImageSbom::detail($result['id'], '', '', 99);
        $this->assertSame([4, 4, 301], [$last['page'] ?? 0, $last['pages'] ?? 0, $last['found'] ?? 0]);
        $this->assertSame(['paquet-0300'], $names($last));
        $html = $this->page('version.php', ['view' => 'licenses', 'id' => $result['id'], 'page' => 2]);
        $this->assertStringContainsString('paquet-0150', $html);
        $this->assertStringNotContainsString('paquet-0050', $html);
        $this->assertStringContainsString('page=3', $html);
        $this->assertStringContainsString('page=1', $html);
    }

    public function testRefusedFilesStoreNothing(): void
    {
        foreach (['', '{}', self::fixture('../scans/trivy.json')] as $content) {
            $this->assertFalse(ImageSbom::import($content, 'x.json')['ok']);
        }
        $this->assertSame(0, countElementsInTable(ImageSbom::getTable(), ['entities_id' => $this->entity]));
    }

    public function testRightsAndEntities(): void
    {
        $id = $this->import('web.spdx.json');
        $html = $this->page('version.php', ['view' => 'licenses']);
        $this->assertStringContainsString('import_sbom', $html);
        $this->assertStringContainsString('purge_sbom', $html);

        $_SESSION['glpiactiveprofile'][ImageScan::RIGHTNAME] = 0;
        $this->assertFalse(ImageSbom::import(self::fixture('web.spdx.json'), 'x.json')['ok']);
        $this->assertFalse(ImageSbom::remove($id));
        $html = $this->page('version.php', ['view' => 'licenses']);
        $this->assertStringNotContainsString('import_sbom', $html);
        $this->assertStringNotContainsString('purge_sbom', $html);

        // Autre entité : ni liste, ni détail, ni suppression.
        $_SESSION['glpiactiveprofile'] = $this->initialProfile;
        $name = 'PHPUnit autre ' . bin2hex(random_bytes(4));
        $other = (int) (new \Entity())->add(['name' => $name, 'entities_id' => 0]);
        \Session::changeActiveEntities($other, false);
        $this->assertSame([], ImageSbom::overview()['sboms']);
        $this->assertNull(ImageSbom::detail($id));
        $this->assertFalse(ImageSbom::remove($id));
        $this->assertSame([], Evidence::imageLicenses()['services'] ?? null);
        \Session::changeActiveEntities($this->entity, true);
        (new \Entity())->delete(['id' => $other], true);

        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = 0;
        $this->assertNull(ImageSbom::detail($id));
        $this->assertNull(Evidence::imageLicenses());
        $_SESSION['glpiactiveprofile'] = $this->initialProfile;
        $this->assertTrue(ImageSbom::remove($id));
    }

    public function testTextsAreEscaped(): void
    {
        $result = ImageSbom::import((string) json_encode([
            'bomFormat'  => 'CycloneDX',
            'metadata'   => ['tools' => [['name' => self::XSS]]],
            'components' => [
                ['type' => self::XSS, 'name' => self::XSS, 'version' => self::XSS, 'licenses' => [
                    ['license' => ['name' => 'AGPL-3.0 ' . self::XSS]],
                ]],
            ],
        ]), self::XSS . '.json', 'registre.exemple.test/boutique/web:2.4.1');
        $this->assertTrue($result['ok'], $result['message']);
        LicenseSettings::save('AGPL-*' . "\n" . self::XSS);
        $service = new Service();
        $service->getFromDB($this->service);
        $pages = [
            $this->page('version.php', ['view' => 'licenses']),
            $this->page('version.php', ['view' => 'licenses', 'id' => $result['id'], 'q' => 'script']),
            $this->page('config.php', ['tab' => 'licenses']),
            self::rendered(static fn () => ImageVersion::displayTabContentForItem($service)),
        ];
        foreach ($pages as $html) {
            $this->assertStringNotContainsString('<script>alert("sbom")', $html);
            $this->assertStringContainsString('&lt;script&gt;', $html);
        }
    }
}

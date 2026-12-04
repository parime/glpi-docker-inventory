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

use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Exposure\CombinationRules;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\Wud\WudMapper;
use PHPUnit\Framework\TestCase;

/**
 * Combinaisons à risque (#85) dans une vraie instance : signaux lus en base (exposition, analyse
 * importée et catalogue KEV, configuration à risque et ses exceptions), sous-page Exposition avec
 * son filtre, onglet du service et fiche. Données fictives ; assertions sur des codes, jamais sur
 * des libellés traduits (la CI tourne en anglais).
 */
final class RiskCombinationTest extends TestCase
{
    private const CVE = 'CVE-2099-8501';

    private string $suffix = '';

    private int $entityId = 0;

    private string $setting = '';

    /** @var list<int> */
    private array $services = [];

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->setting = RiskCombination::scopeSetting();
        RiskCombination::saveScopeSetting(CombinationRules::SCOPE_INTERNET);
        $this->entityId = (int) (new \Entity())->add([
            'name' => 'PHPUnit combinaisons ' . $this->suffix, 'entities_id' => 0,
        ]);
        $this->assertGreaterThan(0, $this->entityId);
        \Session::changeActiveEntities(0, true);
        HarborArtifact::resetCache();
        ExploitSignal::resetCache();
    }

    protected function tearDown(): void
    {
        global $DB;

        if ($this->services !== []) {
            $DB->delete(HardeningException::getTable(), ['plugin_dockerinventory_services_id' => $this->services]);
        }
        foreach ($this->services as $id) {
            (new Service())->delete(['id' => $id], true);
        }
        $DB->delete(ImageScan::getTable(), ['filename' => 'combinaisons-' . $this->suffix . '.json']);
        $DB->delete(ExploitSignal::TABLE, ['cve_id' => self::CVE]);
        (new \Entity())->delete(['id' => $this->entityId], true);
        RiskCombination::saveScopeSetting($this->setting);
        ExploitSignal::resetCache();
        $_GET = $_REQUEST = [];
    }

    /**
     * Service actif de l'entité de test.
     *
     * @param list<string> $hardening Codes des écarts relevés.
     */
    private function service(string $name, string $ports, string $host, array $hardening): int
    {
        $id = (int) (new Service())->add([
            'name'        => $name . '-' . $this->suffix,
            'service_uid' => $name . '-' . $this->suffix,
            'entities_id' => $this->entityId,
            'image'       => 'registry.exemple.test/combinaisons/' . $name . '-' . $this->suffix,
            'tag'         => '1.0.0',
            'ports'       => $ports,
            'routes'      => $host === '' ? '' : ExposureMapper::encode([[
                'source' => ExposureMapper::SOURCE_TRAEFIK, 'host' => $host, 'path' => '/', 'tls' => true,
                'port' => 8080, 'protocol' => 'tcp', 'name' => 'web', 'entrypoints' => 'websecure',
            ]]),
            'hardening'   => HardeningMapper::encode(array_map(
                static fn (string $code): array => ['code' => $code, 'detail' => ''],
                $hardening
            )),
        ]);
        $this->assertGreaterThan(0, $id);
        $this->services[] = $id;

        return $id;
    }

    /**
     * Combinaisons du service, en codes => gravité.
     *
     * @return array<string, string>
     */
    private function combinationsOf(int $id): array
    {
        $service = new Service();
        $this->assertTrue($service->getFromDB($id));
        $combinations = RiskCombination::forServices([$id => $service->fields])[$id] ?? [];

        return array_column($combinations, 'severity', 'code');
    }

    /**
     * Analyse importée de l'image du service : une vulnérabilité critique, citée par le catalogue KEV.
     */
    private function importScanWithKev(int $serviceId): void
    {
        global $DB;

        $service = new Service();
        $this->assertTrue($service->getFromDB($serviceId));
        $image = (string) $service->fields['image'];
        $DB->insert(ImageScan::getTable(), [
            'name'        => $image . ':1.0.0',
            'entities_id' => $this->entityId,
            'image'       => $image,
            'image_key'   => WudMapper::referenceKey($image),
            'tag'         => '1.0.0',
            'scanner'     => 'trivy',
            'critical'    => 1,
            'total'       => 1,
            'findings'    => (string) json_encode([
                ['id' => self::CVE, 'severity' => 'critical', 'package' => 'openssl', 'installed' => '1.0'],
            ]),
            'filename'    => 'combinaisons-' . $this->suffix . '.json',
            'scan_date'   => date('Y-m-d H:i:s'),
        ]);
        $DB->insert(ExploitSignal::TABLE, ['cve_id' => self::CVE, 'is_kev' => 1, 'kev_name' => 'Faille fictive']);
        ExploitSignal::resetCache();
    }

    /**
     * @param array<string, mixed> $get
     */
    private function open(string $page, array $get = []): string
    {
        $_GET = $get;
        $_REQUEST = $get;
        $level = ob_get_level();
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/' . $page);
        } finally {
            $output = '';
            while (ob_get_level() > $level) {
                $output = (string) ob_get_clean() . $output;
            }
            $_GET = $_REQUEST = [];
        }

        return $output;
    }

    public function testExposedPrivilegedServiceIsAHostControlCombination(): void
    {
        $id = $this->service('privilegie', '', 'vitrine-' . $this->suffix . '.exemple.test', [
            HardeningMapper::PRIVILEGED,
        ]);
        $this->assertSame(
            [CombinationRules::HOST_CONTROL => HardeningMapper::SEVERITY_CRITICAL],
            $this->combinationsOf($id)
        );

        // Le même écart sur un service qui n'est joignable que par le réseau interne : rien.
        $internal = $this->service('interne', '', 'vitrine-' . $this->suffix . '.intranet', [
            HardeningMapper::PRIVILEGED,
        ]);
        $this->assertSame([], $this->combinationsOf($internal));
    }

    public function testCurrentExceptionRemovesTheFinding(): void
    {
        global $DB;

        $id = $this->service('exception', '', 'exception-' . $this->suffix . '.exemple.test', [
            HardeningMapper::DOCKER_SOCKET,
        ]);
        $this->assertArrayHasKey(CombinationRules::HOST_CONTROL, $this->combinationsOf($id));
        $DB->insert(HardeningException::getTable(), [
            'entities_id'                        => $this->entityId,
            'plugin_dockerinventory_services_id' => $id,
            'code'                               => HardeningMapper::DOCKER_SOCKET,
            'justification'                      => 'Proxy du socket en lecture seule (fictif)',
            'date_end'                           => date('Y-m-d', strtotime('+30 days')),
        ]);
        $this->assertSame([], $this->combinationsOf($id));
    }

    public function testKevAndMisconfigurationMakeTheTripleCombination(): void
    {
        $id = $this->service('triple', '', 'triple-' . $this->suffix . '.exemple.test', [
            HardeningMapper::SENSITIVE_MOUNT,
            HardeningMapper::ROOT_USER,
        ]);
        $this->assertSame(
            [CombinationRules::WEAK_ISOLATION => HardeningMapper::SEVERITY_HIGH],
            $this->combinationsOf($id)
        );

        $this->importScanWithKev($id);
        $service = new Service();
        $this->assertTrue($service->getFromDB($id));
        $combinations = RiskCombination::forServices([$id => $service->fields])[$id] ?? [];
        $this->assertCount(1, $combinations);
        $this->assertSame(CombinationRules::VULNERABLE_MISCONFIGURED, $combinations[0]['code']);
        $this->assertSame(HardeningMapper::SEVERITY_CRITICAL, $combinations[0]['severity']);
        $this->assertSame(
            [
                CombinationRules::REASON_INTERNET,
                CombinationRules::REASON_KEV,
                CombinationRules::REASON_CRITICAL,
                HardeningMapper::SENSITIVE_MOUNT,
            ],
            $combinations[0]['reasons']
        );
        // Chaque raison a un libellé lisible, distinct de son code.
        foreach ($combinations[0]['reasons'] as $i => $code) {
            $this->assertNotSame('', $combinations[0]['reason_labels'][$i]);
            $this->assertNotSame($code, $combinations[0]['reason_labels'][$i]);
        }
        $this->assertNotSame('', $combinations[0]['help']);
        $this->assertNotSame('', $combinations[0]['fix']);
    }

    public function testHostScopeIsCountedOnlyWhenSelected(): void
    {
        $id = $this->service('hote', '8080:80/tcp', '', [HardeningMapper::ROOT_USER]);
        $this->assertSame([], $this->combinationsOf($id));

        RiskCombination::saveScopeSetting(CombinationRules::SCOPE_HOST);
        $this->assertSame(CombinationRules::SCOPE_HOST, RiskCombination::scopeSetting());
        $this->assertSame([CombinationRules::ROOT => HardeningMapper::SEVERITY_LOW], $this->combinationsOf($id));

        // Valeur inconnue : Internet seulement.
        RiskCombination::saveScopeSetting('partout');
        $this->assertSame(CombinationRules::SCOPE_INTERNET, RiskCombination::scopeSetting());
    }

    public function testRetiredServiceHasNoCombination(): void
    {
        $id = $this->service('retire', '', 'retire-' . $this->suffix . '.exemple.test', [
            HardeningMapper::PRIVILEGED,
        ]);
        (new Service())->update(['id' => $id, 'is_retired' => 1]);
        $this->assertSame([], $this->combinationsOf($id));
    }

    public function testExposurePageFilterTabAndFormShowTheCombination(): void
    {
        $risky = $this->service('risque', '', 'risque-' . $this->suffix . '.exemple.test', [
            HardeningMapper::DOCKER_SOCKET,
        ]);
        $plain = $this->service('sain', '', 'sain-' . $this->suffix . '.exemple.test', []);

        $overview = Exposure::overview(Exposure::FILTER_COMBINATION);
        $ids = array_column($overview['services'], 'id');
        $this->assertContains($risky, $ids);
        $this->assertNotContains($plain, $ids);
        $this->assertContains($risky, array_column($overview['combinations'], 'id'));
        $this->assertGreaterThanOrEqual(1, $overview['counts']['combination']);
        $this->assertContains($plain, array_column(Exposure::overview()['services'], 'id'));

        $page = $this->open('front/version.php', ['view' => 'exposure', 'filter' => 'combination']);
        $this->assertStringContainsString('risque-' . $this->suffix, $page);
        $this->assertStringNotContainsString('sain-' . $this->suffix, $page);
        $this->assertStringContainsString('data-dockerinventory-combinations=', $page);
        $this->assertStringContainsString('data-dockerinventory-combination="exposed_host_control"', $page);
        $this->assertStringContainsString('filter=combination', $page);

        $item = new Service();
        $this->assertTrue($item->getFromDB($risky));
        ob_start();
        Exposure::displayTabContentForItem($item);
        $tab = (string) ob_get_clean();
        $this->assertStringContainsString('data-dockerinventory-combinations="1"', $tab);
        $this->assertStringContainsString('ti-alert-hexagon', $tab);

        $form = $this->open('front/service.form.php', ['id' => $risky]);
        $this->assertStringContainsString('data-dockerinventory-combination="exposed_host_control"', $form);
        $this->assertStringContainsString('filter=combination', $form);
        $this->assertStringNotContainsString(
            'data-dockerinventory-combination=',
            $this->open('front/service.form.php', ['id' => $plain])
        );
    }

    public function testSettingIsShownInTheKnownExploitationTab(): void
    {
        $page = $this->open('front/config.php', ['tab' => 'exploits']);
        $this->assertStringContainsString('name="combination_scope"', $page);
        $this->assertStringContainsString('save_combinations', $page);
        $this->assertStringContainsString('value="host"', $page);
    }
}

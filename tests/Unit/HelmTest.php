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

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\ResponseTooLargeException;
use GlpiPlugin\Dockerinventory\Compat\UrlNotAllowedException;
use GlpiPlugin\Dockerinventory\Helm\ChartIndex;
use GlpiPlugin\Dockerinventory\Helm\ChartRepository;
use GlpiPlugin\Dockerinventory\Helm\HelmContext;
use GlpiPlugin\Dockerinventory\Helm\HelmException;
use GlpiPlugin\Dockerinventory\Helm\HelmInventory;
use GlpiPlugin\Dockerinventory\Helm\HelmMapper;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Tests\HelmFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Releases Helm (#88) : étiquettes, index de dépôt de charts, erreurs, sans GLPI ni réseau.
 */
final class HelmTest extends TestCase
{
    public function testSecretsAreNeverRead(): void
    {
        $paths = KubernetesClient::RESOURCES + KubernetesClient::RBAC_RESOURCES + KubernetesClient::TRIVY_RESOURCES;
        $this->assertNotContains('/api/v1/secrets', $paths);
        $this->assertSame([], array_diff(HelmMapper::RESOURCES, array_keys(KubernetesClient::RESOURCES)));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function chartLabels(): array
    {
        return [
            'simple'        => ['ingress-nginx-4.11.3', 'ingress-nginx', '4.11.3'],
            'préfixe v'     => ['cert-manager-v1.16.2', 'cert-manager', 'v1.16.2'],
            'métadonnées'   => ['supervision-104.1.0_up57.0.3', 'supervision', '104.1.0_up57.0.3'],
            'préversion'    => ['base-2-1.0.0-rc.1', 'base-2', '1.0.0-rc.1'],
            'sans version'  => ['mon-chart', 'mon-chart', ''],
            'incomplète'    => ['mon-chart-1.2', 'mon-chart-1.2', ''],
            'peut-être coupée' => [str_repeat('a', 56) . '-1.2.3', str_repeat('a', 56) . '-1.2.3', ''],
            'absente'       => ['', '', ''],
        ];
    }

    #[DataProvider('chartLabels')]
    public function testChartLabel(string $label, string $chart, string $version): void
    {
        $this->assertSame([$chart, $version], HelmMapper::chart($label));
    }

    public function testReleasesFromLabels(): void
    {
        $object = static fn (string $namespace, array $metadata): array
            => ['metadata' => ['name' => 'x', 'namespace' => $namespace] + $metadata];
        $foreign = HelmFixture::metadata('autre', 'autre-1.0.0');
        $foreign['labels']['app.kubernetes.io/managed-by'] = 'kustomize';

        $releases = HelmMapper::releases([
            $object('boutique', HelmFixture::metadata('site', 'vitrine-1.2.0', '7')),
            $object('boutique', HelmFixture::metadata('site', 'vitrine-1.10.0', '8')),
            $object('boutique', HelmFixture::metadata('site', 'cache-3.0.0')),
            $object('boutique', HelmFixture::metadata('site', '')),
            // Objet posé dans un autre namespace que celui de la release.
            $object('outils', HelmFixture::metadata('agent', '', '', 'supervision')),
            $object('kube-system', HelmFixture::metadata('dns', 'dns-1.0.0')),
            $object('boutique', $foreign),
            ['metadata' => 'illisible'],
        ], static fn (string $namespace): bool => $namespace === 'kube-system');

        $this->assertSame([
            ['name' => 'site', 'namespace' => 'boutique', 'chart' => 'cache', 'chart_version' => '3.0.0',
                'app_version' => ''],
            ['name' => 'site', 'namespace' => 'boutique', 'chart' => 'vitrine', 'chart_version' => '1.10.0',
                'app_version' => '8'],
            ['name' => 'agent', 'namespace' => 'supervision', 'chart' => '', 'chart_version' => '',
                'app_version' => ''],
        ], $releases);
    }

    public function testIndexVersionsOfOneChart(): void
    {
        $index = HelmFixture::index([
            'cache' => ['3.0.0'], 'vitrine' => ['2.0.0', '1.10.0'], 'vitrine-pro' => ['5.0.0'],
        ]);

        $this->assertSame(['2.0.0', '1.10.0'], ChartIndex::versions($index, 'vitrine'));
        $this->assertSame(['5.0.0'], ChartIndex::versions(str_replace("\n", "\r\n", $index), 'vitrine-pro'));
        $this->assertSame([], ChartIndex::versions($index, 'inconnu'));
        $this->assertSame([], ChartIndex::versions($index, ''));
        $this->assertSame([], ChartIndex::versions("apiVersion: v1\nentries: {}\n", 'vitrine'));
        // Dernier bloc sans clé après lui, version qui n'est pas du texte ignorée.
        $this->assertSame([], ChartIndex::versions("entries:\n  a:\n  - version: 1.2\n  - texte", 'a'));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function badIndexes(): array
    {
        return [
            'page HTML'     => ['<html></html>', HelmException::UNEXPECTED],
            'YAML invalide' => ["entries:\n  a:\n  - version: \"1.0.0\n", HelmException::UNEXPECTED],
            'pas une liste' => ["entries:\n  a: texte\n", HelmException::UNEXPECTED],
            'chart énorme'  => [
                "entries:\n  a:\n  - d: " . str_repeat('x', ChartIndex::MAX_CHART_BYTES), HelmException::TOO_LARGE,
            ],
        ];
    }

    #[DataProvider('badIndexes')]
    public function testBadIndexIsRefused(string $index, string $code): void
    {
        $this->expectExceptionObject(new HelmException($code));
        ChartIndex::versions($index, 'a');
    }

    public function testIndexNeverBuildsObjects(): void
    {
        $index = "entries:\n  a:\n  - version: !php/object 'O:8:\"stdClass\":0:{}'\n  - version: 1.0.0\n";
        try {
            $this->assertSame(['1.0.0'], ChartIndex::versions($index, 'a'));
        } catch (HelmException $e) {
            $this->assertSame(HelmException::UNEXPECTED, $e->getMessage());
        }
    }

    public function testLatestNeedsTheDeployedVersion(): void
    {
        $this->assertSame('2.0.0', HelmInventory::latest('1.10.0', ['1.10.0', '2.0.0', '3.0.0-rc.1']));
        $this->assertSame('104.2.0+up58.0.0', HelmInventory::latest(
            '104.1.0_up57.0.3',
            ['104.1.0+up57.0.3', '104.2.0+up58.0.0']
        ));
        // Chart de même nom dans un autre dépôt : aucune comparaison.
        $this->assertNull(HelmInventory::latest('1.10.0', ['7.0.0']));
    }

    public function testRepositoryAddresses(): void
    {
        $urls = ChartRepository::urls(" https://a.exemple.test/charts/index.yaml\r\nhttps://a.exemple.test/charts/ \n");
        $this->assertSame(['https://a.exemple.test/charts'], $urls);
        $this->assertNull(ChartRepository::invalid($urls));
        foreach (['http://a.exemple.test', 'oci://a.exemple.test/x', 'https://u:p@a.exemple.test', 'texte'] as $url) {
            $this->assertSame($url, ChartRepository::invalid([$url]));
        }
    }

    public function testRepositoryReadsOnlyTheIndex(): void
    {
        $asked = [];
        $repository = new ChartRepository(static function (string $url) use (&$asked): string {
            $asked[] = $url;

            return 'entries: {}';
        });
        $this->assertSame('entries: {}', $repository->index('https://a.exemple.test/charts'));
        $this->assertSame(['https://a.exemple.test/charts/index.yaml'], $asked);

        $this->expectExceptionObject(new HelmException(HelmException::TOO_LARGE));
        (new ChartRepository(static fn (): string => str_repeat('x', ChartRepository::MAX_BYTES + 1)))->index('');
    }

    /**
     * @return array<string, array{\Throwable, string}>
     */
    public static function failures(): array
    {
        $large = new ResponseTooLargeException();

        return [
            'introuvable'  => [new \RuntimeException('HTTP 404 returned for "x".'), HelmException::NOT_FOUND],
            'refusé'       => [new \RuntimeException('HTTP 403 returned for "x".'), HelmException::REFUSED],
            'redirection'  => [new \RuntimeException('HTTP 302 returned for "x".'), HelmException::REDIRECTED],
            'réseau privé' => [new \RuntimeException('IP is blocked for "x".'), HelmException::PRIVATE_NETWORK],
            'certificat'   => [new \RuntimeException('SSL certificate problem'), HelmException::CERTIFICATE],
            'trop gros'    => [new \RuntimeException('enveloppe', 0, $large), HelmException::TOO_LARGE],
            'liste GLPI'   => [new UrlNotAllowedException(), Http::URL_NOT_ALLOWED],
            'erreur 500'   => [new \RuntimeException('HTTP 500 returned for "x".'), HelmException::UNREACHABLE],
            'délai'        => [new \RuntimeException('Idle timeout'), HelmException::UNREACHABLE],
        ];
    }

    #[DataProvider('failures')]
    public function testFailuresBecomeStableCodes(\Throwable $failure, string $code): void
    {
        $repository = new ChartRepository(static fn (): string => throw $failure);
        try {
            $repository->index('https://a.exemple.test');
            $this->fail('exception attendue');
        } catch (HelmException $e) {
            $this->assertSame($code, $e->getMessage());
            $this->assertArrayHasKey($code, HelmException::labels());
        }
    }

    public function testContextName(): void
    {
        $this->assertSame('Helm', HelmContext::getTypeName());
    }
}

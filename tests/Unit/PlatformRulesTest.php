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

use GlpiPlugin\Dockerinventory\Platform\PlatformRules;
use GlpiPlugin\Dockerinventory\Ticket\PlatformTicketPolicy;
use GlpiPlugin\Dockerinventory\Ticket\TicketPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Plateforme (#201) : versions, décalage kubelet / serveur, API retirées, décision du ticket.
 */
final class PlatformRulesTest extends TestCase
{
    public function testVersionKeepsTheDistributionSuffixApart(): void
    {
        $this->assertSame(
            ['version' => '1.31.4', 'numbers' => [1, 31, 4], 'suffix' => '+k3s1'],
            PlatformRules::version('v1.31.4+k3s1')
        );
        $this->assertSame('-eks-a5ec690', PlatformRules::version('v1.29.0-eks-a5ec690')['suffix'] ?? '');
        $this->assertSame('', PlatformRules::version('27.5.1')['suffix'] ?? 'x');
        $this->assertNull(PlatformRules::version('latest'));
        $this->assertNull(PlatformRules::version(''));
    }

    public function testNodeVersions(): void
    {
        $this->assertSame(
            ['kubelet' => 'v1.31.4', 'runtime' => 'containerd', 'runtime_version' => '1.7.23'],
            PlatformRules::nodeVersions('v1.31.4 (containerd://1.7.23)')
        );
        $this->assertSame(
            ['kubelet' => 'v1.31.4', 'runtime' => '', 'runtime_version' => ''],
            PlatformRules::nodeVersions('v1.31.4')
        );
        $this->assertSame('cri-o', PlatformRules::nodeVersions('v1.30.1 (cri-o://1.30.0)')['runtime']);
        $this->assertSame('', PlatformRules::product(PlatformRules::COMPONENT_RUNTIME, 'cri-o'));
        $this->assertSame('docker-engine', PlatformRules::product(PlatformRules::COMPONENT_RUNTIME, 'docker'));
    }

    /**
     * @return iterable<string, array{string, string, string|null}>
     */
    public static function skews(): iterable
    {
        yield 'même version' => ['v1.31.4', 'v1.31.9', null];
        yield 'trois mineures de retard' => ['v1.31.4', 'v1.28.0', null];
        yield 'quatre mineures de retard' => ['v1.31.4', 'v1.27.0', PlatformRules::SKEW_TOO_OLD];
        yield 'kubelet plus récent' => ['v1.31.4', 'v1.32.0', PlatformRules::SKEW_NEWER];
        yield 'avant 1.25 : deux admises' => ['v1.26.0', 'v1.24.0', null];
        yield 'avant 1.25 : trois refusées' => ['v1.27.0', 'v1.24.0', PlatformRules::SKEW_TOO_OLD];
        yield 'serveur inconnu' => ['', 'v1.24.0', null];
        yield 'distribution' => ['v1.31.4+k3s1', 'v1.31.4+k3s1', null];
    }

    #[DataProvider('skews')]
    public function testSkew(string $server, string $kubelet, ?string $expected): void
    {
        $this->assertSame($expected, PlatformRules::skew($server, $kubelet));
    }

    public function testRemovedOn(): void
    {
        $this->assertTrue(PlatformRules::isRemovedOn('v1.25.0', '1.25'));
        $this->assertFalse(PlatformRules::isRemovedOn('v1.24.9', '1.25'));
        $this->assertFalse(PlatformRules::isRemovedOn('', '1.25'));
    }

    public function testMigrationsKeepOnlyTheApiVersionAndTheManager(): void
    {
        $applied = (string) json_encode([
            'apiVersion' => 'extensions/v1beta1',
            'spec'       => ['valeur' => 'temoin-jamais-gardee'],
        ]);
        $items = [
            ['metadata' => [
                'namespace'     => 'boutique',
                'name'          => 'vitrine',
                'managedFields' => [
                    ['manager' => 'outil-fictif', 'apiVersion' => 'networking.k8s.io/v1beta1'],
                    ['manager' => 'controleur', 'apiVersion' => 'networking.k8s.io/v1'],
                ],
                'annotations'   => ['kubectl.kubernetes.io/last-applied-configuration' => $applied],
            ]],
            ['metadata' => ['namespace' => 'ignore', 'name' => 'x', 'managedFields' => [
                ['manager' => 'm', 'apiVersion' => 'extensions/v1beta1'],
            ]]],
        ];
        $found = PlatformRules::migrations('ingress', $items, static fn (string $ns): bool => $ns === 'ignore');

        $this->assertSame(
            [
                ['networking.k8s.io/v1beta1', 'managed_fields', 'outil-fictif'],
                ['extensions/v1beta1', 'last_applied', ''],
            ],
            array_map(static fn (array $m): array => [$m['api_version'], $m['source'], $m['manager']], $found)
        );
        $this->assertStringNotContainsString('temoin', (string) json_encode($found));
    }

    public function testControlledReplicaSetIsLeftToItsDeployment(): void
    {
        $item = ['metadata' => [
            'namespace'       => 'n',
            'name'            => 'r',
            'managedFields'   => [['manager' => 'm', 'apiVersion' => 'apps/v1beta2']],
            'ownerReferences' => [['kind' => 'Deployment', 'name' => 'd', 'controller' => true]],
        ]];
        $this->assertSame([], PlatformRules::migrations('replicaset', [$item]));
        unset($item['metadata']['ownerReferences']);
        $this->assertCount(1, PlatformRules::migrations('replicaset', [$item]));
    }

    public function testTicketDecision(): void
    {
        $this->assertSame(TicketPolicy::ACTION_NONE, PlatformTicketPolicy::decide([], null, false));
        $this->assertSame(TicketPolicy::ACTION_CREATE, PlatformTicketPolicy::decide(['a'], null, false));
        $this->assertSame(TicketPolicy::ACTION_NONE, PlatformTicketPolicy::decide(['a'], ['a'], true));
        $this->assertSame(TicketPolicy::ACTION_FOLLOWUP, PlatformTicketPolicy::decide(['a', 'b'], ['a'], true));
        $this->assertSame(TicketPolicy::ACTION_FOLLOWUP, PlatformTicketPolicy::decide([], ['a'], true));
        $this->assertSame(TicketPolicy::ACTION_NONE, PlatformTicketPolicy::decide(['a'], ['a', 'b'], false));
        $this->assertSame(TicketPolicy::ACTION_CREATE, PlatformTicketPolicy::decide(['c'], ['a'], false));
    }
}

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

use GlpiPlugin\Dockerinventory\Exposure\CombinationRules;
use GlpiPlugin\Dockerinventory\Exposure\ExposureMapper;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper as M;
use GlpiPlugin\Dockerinventory\Kubernetes\NamespacePosture as P;
use PHPUnit\Framework\TestCase;

/**
 * Protections des namespaces (#199), règles pures.
 */
final class NamespacePostureTest extends TestCase
{
    public function testPolicyTypesDefaultsFromOfficialApi(): void
    {
        $this->assertSame(['Ingress'], P::policyTypes([]));
        $this->assertSame(['Ingress'], P::policyTypes(['egress' => []]));
        $this->assertSame(['Ingress', 'Egress'], P::policyTypes(['egress' => [['ports' => []]]]));
        $this->assertSame(['Egress'], P::policyTypes(['policyTypes' => ['Egress'], 'ingress' => [[]]]));
    }

    public function testSelectorCombinesLabelsAndExpressions(): void
    {
        $labels = ['app' => 'web', 'tier' => 'front'];
        $this->assertTrue(P::selects([], $labels));
        $this->assertTrue(P::selects([], []));
        $this->assertTrue(P::selects(['matchLabels' => ['app' => 'web']], $labels));
        $this->assertFalse(P::selects(['matchLabels' => ['app' => 'api']], $labels));
        $in = ['key' => 'tier', 'operator' => 'In', 'values' => ['front', 'back']];
        $this->assertTrue(P::selects(['matchLabels' => ['app' => 'web'], 'matchExpressions' => [$in]], $labels));
        $this->assertFalse(P::selects(['matchLabels' => ['app' => 'api'], 'matchExpressions' => [$in]], $labels));
        $expression = static fn (string $key, string $operator, array $values = []): array
            => ['matchExpressions' => [['key' => $key, 'operator' => $operator, 'values' => $values]]];
        $this->assertFalse(P::selects($expression('tier', 'NotIn', ['front']), $labels));
        // NotIn et DoesNotExist visent aussi les objets sans la clé.
        $this->assertTrue(P::selects($expression('absent', 'NotIn', ['x']), $labels));
        $this->assertTrue(P::selects($expression('absent', 'DoesNotExist'), $labels));
        $this->assertTrue(P::selects($expression('tier', 'Exists'), $labels));
        $this->assertFalse(P::selects($expression('absent', 'Exists'), $labels));
        $this->assertFalse(P::selects($expression('tier', 'Inconnu'), $labels));
    }

    public function testDefaultDenyAndCoverage(): void
    {
        $policies = P::policies([
            ['metadata' => ['namespace' => 'a'], 'spec' => ['podSelector' => [], 'policyTypes' => ['Ingress']]],
            ['metadata' => ['namespace' => 'a'], 'spec' => [
                'podSelector' => ['matchLabels' => ['app' => 'web']],
                'policyTypes' => ['Egress'],
                'egress'      => [['ports' => []]],
            ]],
        ]);
        $pods = [
            ['namespace' => 'a', 'workload' => 'deployment/web', 'labels' => ['app' => 'web']],
            ['namespace' => 'a', 'workload' => 'deployment/api', 'labels' => ['app' => 'api']],
        ];
        $network = P::network($policies['a'], $pods);
        $this->assertSame(2, $network['count']);
        $this->assertTrue($network['deny_ingress']);
        $this->assertFalse($network['deny_egress']);
        $this->assertSame([], $network['uncovered_ingress']);
        $this->assertSame(['deployment/api'], $network['uncovered_egress']);
    }

    public function testAllowAllCancelsDefaultDeny(): void
    {
        $policies = P::policies([
            ['metadata' => ['namespace' => 'a'], 'spec' => ['podSelector' => [], 'policyTypes' => ['Ingress']]],
            ['metadata' => ['namespace' => 'a'], 'spec' => ['podSelector' => [], 'ingress' => [[]]]],
        ]);
        $this->assertFalse(P::network($policies['a'], [])['deny_ingress']);
    }

    public function testLevelsAndFindings(): void
    {
        $levels = P::levels([
            ['metadata' => ['name' => 'a', 'labels' => [
                'pod-security.kubernetes.io/enforce' => 'restricted',
                'pod-security.kubernetes.io/audit'   => 'baseline',
            ]]],
            ['metadata' => ['name' => 'b', 'labels' => ['pod-security.kubernetes.io/enforce' => 'privileged']]],
        ]);
        $this->assertSame(['enforce' => 'restricted', 'audit' => 'baseline', 'warn' => ''], $levels['a']);
        $none = P::network([], []);
        $this->assertSame([], P::findings($levels['a'], null, 'a', 'deployment/web'));
        $this->assertSame(
            [M::NO_NETWORK_POLICY, M::POD_SECURITY_OPEN],
            array_keys(P::findings($levels['b'], $none, 'b', 'deployment/web'))
        );
        // Politiques non lues : jamais « aucune politique ».
        $this->assertSame(
            [M::POD_SECURITY_OPEN],
            array_keys(P::findings($levels['b'], null, 'b', 'deployment/web'))
        );
    }

    public function testChosenSeverityAndExposedCombination(): void
    {
        $overrides = [M::NO_NETWORK_POLICY => M::SEVERITY_CRITICAL, M::PRIVILEGED => M::SEVERITY_LOW];
        $this->assertSame(M::SEVERITY_CRITICAL, M::severity(M::NO_NETWORK_POLICY, $overrides));
        // Seuls les écarts de namespace sont réglables.
        $this->assertSame(M::SEVERITY_CRITICAL, M::severity(M::PRIVILEGED, $overrides));
        $this->assertSame(M::SEVERITY_CRITICAL, M::worst([M::NO_NETWORK_POLICY], $overrides));

        $signals = ['scope' => ExposureMapper::SCOPE_INTERNET, 'kev' => 0, 'critical' => 0,
            'hardening' => [M::NO_NETWORK_POLICY, M::INGRESS_UNRESTRICTED]];
        $combinations = CombinationRules::evaluate($signals);
        $this->assertSame([CombinationRules::NO_NETWORK_POLICY], array_column($combinations, 'code'));
        $this->assertSame(M::SEVERITY_HIGH, $combinations[0]['severity']);
        $signals['scope'] = '';
        $this->assertSame([], CombinationRules::evaluate($signals));
    }
}

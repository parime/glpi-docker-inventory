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
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Combinaisons à risque (#85) : calcul local à partir de signaux fictifs (portée de l'exposition,
 * vulnérabilités de l'image, écarts de configuration ouverts).
 */
final class CombinationRulesTest extends TestCase
{
    /**
     * @param list<string> $hardening
     * @return array{scope: string, kev: int, critical: int, hardening: list<string>}
     */
    private static function signals(string $scope, int $kev = 0, int $critical = 0, array $hardening = []): array
    {
        return ['scope' => $scope, 'kev' => $kev, 'critical' => $critical, 'hardening' => $hardening];
    }

    /**
     * @param list<array{code: string, severity: string, scope: string, reasons: list<string>}> $combinations
     * @return array<string, string> Code => gravité.
     */
    private static function codes(array $combinations): array
    {
        return array_column($combinations, 'severity', 'code');
    }

    public function testServiceThatIsNotExposedHasNoCombination(): void
    {
        foreach (['', ExposureMapper::SCOPE_INTERNAL, ExposureMapper::SCOPE_LOCAL] as $scope) {
            $signals = self::signals($scope, 3, 5, [HardeningMapper::PRIVILEGED, HardeningMapper::ROOT_USER]);
            $this->assertSame([], CombinationRules::evaluate($signals), $scope);
            $this->assertSame([], CombinationRules::evaluate($signals, CombinationRules::SCOPE_HOST), $scope);
        }
    }

    public function testExposedServiceWithoutOtherSignalHasNoCombination(): void
    {
        $this->assertSame([], CombinationRules::evaluate(self::signals(ExposureMapper::SCOPE_INTERNET)));
        // Écarts moyens ou bas autres que root : pas de combinaison.
        $this->assertSame([], CombinationRules::evaluate(self::signals(
            ExposureMapper::SCOPE_INTERNET,
            0,
            0,
            [HardeningMapper::NO_MEMORY_LIMIT, HardeningMapper::ADDED_CAPABILITIES, HardeningMapper::WRITABLE_ROOTFS]
        )));
    }

    /**
     * @return iterable<string, array{0: array{scope: string, kev: int, critical: int, hardening: list<string>},
     *     1: array<string, string>}>
     */
    public static function internetCases(): iterable
    {
        $internet = ExposureMapper::SCOPE_INTERNET;
        yield 'KEV' => [
            self::signals($internet, 1),
            [CombinationRules::KEV => HardeningMapper::SEVERITY_CRITICAL],
        ];
        yield 'vulnérabilité critique' => [
            self::signals($internet, 0, 2),
            [CombinationRules::CRITICAL_VULNERABILITY => HardeningMapper::SEVERITY_HIGH],
        ];
        yield 'mode privilégié' => [
            self::signals($internet, 0, 0, [HardeningMapper::PRIVILEGED]),
            [CombinationRules::HOST_CONTROL => HardeningMapper::SEVERITY_CRITICAL],
        ];
        yield 'socket du moteur' => [
            self::signals($internet, 0, 0, [HardeningMapper::DOCKER_SOCKET]),
            [CombinationRules::HOST_CONTROL => HardeningMapper::SEVERITY_CRITICAL],
        ];
        yield 'montage sensible' => [
            self::signals($internet, 0, 0, [HardeningMapper::SENSITIVE_MOUNT]),
            [CombinationRules::WEAK_ISOLATION => HardeningMapper::SEVERITY_HIGH],
        ];
        yield 'root' => [
            self::signals($internet, 0, 0, [HardeningMapper::ROOT_USER]),
            [CombinationRules::ROOT => HardeningMapper::SEVERITY_MEDIUM],
        ];
        yield 'vulnérabilité et root : deux combinaisons' => [
            self::signals($internet, 0, 1, [HardeningMapper::ROOT_USER]),
            [
                CombinationRules::CRITICAL_VULNERABILITY => HardeningMapper::SEVERITY_HIGH,
                CombinationRules::ROOT                   => HardeningMapper::SEVERITY_MEDIUM,
            ],
        ];
        yield 'triple : KEV et socket' => [
            self::signals($internet, 1, 0, [HardeningMapper::DOCKER_SOCKET, HardeningMapper::ROOT_USER]),
            [CombinationRules::VULNERABLE_MISCONFIGURED => HardeningMapper::SEVERITY_CRITICAL],
        ];
        yield 'triple : critique et réseau de l\'hôte' => [
            self::signals($internet, 0, 4, [HardeningMapper::HOST_NETWORK]),
            [CombinationRules::VULNERABLE_MISCONFIGURED => HardeningMapper::SEVERITY_CRITICAL],
        ];
    }

    /**
     * @param array{scope: string, kev: int, critical: int, hardening: list<string>} $signals
     * @param array<string, string> $expected
     */
    #[DataProvider('internetCases')]
    public function testInternetCombinations(array $signals, array $expected): void
    {
        $this->assertSame($expected, self::codes(CombinationRules::evaluate($signals)));
    }

    public function testHostScopeCountsOnlyWhenTheSettingAsksForIt(): void
    {
        $signals = self::signals(ExposureMapper::SCOPE_HOST, 1, 0, [HardeningMapper::PRIVILEGED]);
        $this->assertSame([], CombinationRules::evaluate($signals));
        $this->assertSame([], CombinationRules::evaluate($signals, CombinationRules::SCOPE_INTERNET));

        $combinations = CombinationRules::evaluate($signals, CombinationRules::SCOPE_HOST);
        $this->assertSame(
            [CombinationRules::VULNERABLE_MISCONFIGURED => HardeningMapper::SEVERITY_HIGH],
            self::codes($combinations)
        );
        $this->assertSame(ExposureMapper::SCOPE_HOST, $combinations[0]['scope']);
        $this->assertSame(
            [CombinationRules::REASON_HOST, CombinationRules::REASON_KEV, HardeningMapper::PRIVILEGED],
            $combinations[0]['reasons']
        );

        // Sur le réseau de l'hôte, chaque gravité descend d'un cran.
        $this->assertSame(
            [
                CombinationRules::CRITICAL_VULNERABILITY => HardeningMapper::SEVERITY_MEDIUM,
                CombinationRules::ROOT                   => HardeningMapper::SEVERITY_LOW,
            ],
            self::codes(CombinationRules::evaluate(
                self::signals(ExposureMapper::SCOPE_HOST, 0, 1, [HardeningMapper::ROOT_USER]),
                CombinationRules::SCOPE_HOST
            ))
        );
    }

    public function testReasonsAreReadableAndCompleteForTheTripleCombination(): void
    {
        $combinations = CombinationRules::evaluate(self::signals(
            ExposureMapper::SCOPE_INTERNET,
            2,
            3,
            [HardeningMapper::PRIVILEGED, HardeningMapper::HOST_PID, HardeningMapper::ROOT_USER]
        ));
        $this->assertCount(1, $combinations);
        $this->assertSame(
            [
                CombinationRules::REASON_INTERNET,
                CombinationRules::REASON_KEV,
                CombinationRules::REASON_CRITICAL,
                HardeningMapper::PRIVILEGED,
                HardeningMapper::HOST_PID,
            ],
            $combinations[0]['reasons']
        );
    }

    public function testOnlyTheWorstConfigurationCombinationIsKept(): void
    {
        $combinations = CombinationRules::evaluate(self::signals(
            ExposureMapper::SCOPE_INTERNET,
            0,
            0,
            [HardeningMapper::ROOT_USER, HardeningMapper::DANGEROUS_CAPABILITIES, HardeningMapper::DOCKER_SOCKET]
        ));
        $this->assertSame(
            [CombinationRules::HOST_CONTROL => HardeningMapper::SEVERITY_CRITICAL],
            self::codes($combinations)
        );
        $this->assertSame(
            [CombinationRules::REASON_INTERNET, HardeningMapper::DOCKER_SOCKET],
            $combinations[0]['reasons']
        );
    }

    public function testMostSevereCombinationComesFirst(): void
    {
        // KEV (critique) et root (moyenne) : la plus grave d'abord.
        $combinations = CombinationRules::evaluate(self::signals(
            ExposureMapper::SCOPE_INTERNET,
            1,
            0,
            [HardeningMapper::ROOT_USER]
        ));
        $this->assertSame([CombinationRules::KEV, CombinationRules::ROOT], array_column($combinations, 'code'));
    }

    public function testUnknownHardeningCodesAreIgnored(): void
    {
        $this->assertSame([], CombinationRules::evaluate(self::signals(
            ExposureMapper::SCOPE_INTERNET,
            0,
            0,
            ['inconnu', 'env_secret']
        )));
    }

    /**
     * Secret en clair (#200) : sa propre combinaison, à côté de l'isolement ou de root ; dans la
     * combinaison triple avec une vulnérabilité grave.
     */
    public function testPlainTextSecretOnAnExposedService(): void
    {
        $secret = HardeningMapper::PLAINTEXT_SECRET;
        $internet = CombinationRules::evaluate(self::signals(ExposureMapper::SCOPE_INTERNET, 0, 0, [$secret]));
        $this->assertSame(
            [CombinationRules::PLAINTEXT_SECRET => HardeningMapper::SEVERITY_HIGH],
            self::codes($internet)
        );
        $this->assertSame([CombinationRules::REASON_INTERNET, $secret], $internet[0]['reasons']);

        $host = self::signals(ExposureMapper::SCOPE_HOST, 0, 0, [$secret, HardeningMapper::HOST_NETWORK]);
        $this->assertSame([], CombinationRules::evaluate($host));
        $combinations = CombinationRules::evaluate($host, CombinationRules::SCOPE_HOST);
        $this->assertSame([
            CombinationRules::WEAK_ISOLATION   => HardeningMapper::SEVERITY_MEDIUM,
            CombinationRules::PLAINTEXT_SECRET => HardeningMapper::SEVERITY_MEDIUM,
        ], self::codes($combinations));
        $this->assertNotContains($secret, $combinations[0]['reasons']);

        $root = self::signals(ExposureMapper::SCOPE_INTERNET, 0, 0, [$secret, HardeningMapper::ROOT_USER]);
        $this->assertSame(
            [CombinationRules::PLAINTEXT_SECRET, CombinationRules::ROOT],
            array_column(CombinationRules::evaluate($root), 'code')
        );

        $triple = CombinationRules::evaluate(self::signals(ExposureMapper::SCOPE_INTERNET, 1, 0, [$secret]));
        $this->assertSame([CombinationRules::VULNERABLE_MISCONFIGURED], array_column($triple, 'code'));
        $this->assertContains($secret, $triple[0]['reasons']);
    }

    public function testRuntimeAlertOnAnExposedServiceIsAddedToTheOthers(): void
    {
        $internet = self::signals(ExposureMapper::SCOPE_INTERNET, 1) + ['runtime' => true];
        $this->assertSame([
            CombinationRules::RUNTIME_ALERT => HardeningMapper::SEVERITY_CRITICAL,
            CombinationRules::KEV           => HardeningMapper::SEVERITY_CRITICAL,
        ], self::codes(CombinationRules::evaluate($internet)));
        $host = self::signals(ExposureMapper::SCOPE_HOST) + ['runtime' => true];
        $this->assertSame([], CombinationRules::evaluate($host));
        $this->assertSame(
            [CombinationRules::RUNTIME_ALERT => HardeningMapper::SEVERITY_HIGH],
            self::codes(CombinationRules::evaluate($host, CombinationRules::SCOPE_HOST))
        );
        $this->assertSame([], CombinationRules::evaluate(self::signals('') + ['runtime' => true]));
    }

    public function testSettingIsReadDefensively(): void
    {
        $this->assertSame(CombinationRules::SCOPE_INTERNET, CombinationRules::normalizeSetting(''));
        $this->assertSame(CombinationRules::SCOPE_INTERNET, CombinationRules::normalizeSetting('partout'));
        $this->assertSame(CombinationRules::SCOPE_HOST, CombinationRules::normalizeSetting('host'));
    }
}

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

use GlpiPlugin\Dockerinventory\Sizing\ResourceMapper;
use GlpiPlugin\Dockerinventory\Sizing\SizingRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Dimensionnement (#93) : lecture des quantités et des compteurs, verdicts. Fonctions pures.
 */
final class SizingTest extends TestCase
{
    private const MIB = 1048576;

    private const SETTINGS = ['threshold' => 50, 'min_samples' => 48, 'min_days' => 7];

    /**
     * @return array<string, array{mixed, float|null}>
     */
    public static function quantities(): array
    {
        return [
            'millicœurs'      => ['250m', 0.25],
            'nanocœurs'       => ['9559630n', 0.00955963],
            'microcœurs'      => ['45000u', 0.045],
            'cœurs'           => ['1.5', 1.5],
            'nombre'          => [2, 2.0],
            'mébioctets'      => ['128Mi', 134217728.0],
            'mégaoctets'      => ['128M', 128000000.0],
            'exposant'        => ['1e3', 1000.0],
            'unité inconnue'  => ['12Mo', null],
            'négatif'         => ['-1', null],
            'nombre négatif'  => [-1, null],
            'vide'            => ['', null],
            'pas une valeur'  => [['1'], null],
        ];
    }

    #[DataProvider('quantities')]
    public function testQuantity(mixed $value, ?float $expected): void
    {
        $quantity = ResourceMapper::quantity($value);
        if ($expected === null) {
            $this->assertNull($quantity);
            return;
        }
        $this->assertEqualsWithDelta($expected, $quantity, 1e-9);
    }

    public function testPodReservesItsLimitWithoutRequest(): void
    {
        $this->assertSame(
            self::reserved(250000, 250000, 64 * self::MIB, 256 * self::MIB),
            ResourceMapper::fromPodContainer(['resources' => [
                'limits'   => ['cpu' => '250m', 'memory' => '256Mi'],
                'requests' => ['memory' => '64Mi'],
            ]])
        );
        $this->assertSame(self::reserved(), ResourceMapper::fromPodContainer(['name' => 'journal']));
    }

    public function testDockerReservations(): void
    {
        $this->assertSame(
            self::reserved(250000, 1000000, 128 * self::MIB, 512 * self::MIB),
            ResourceMapper::fromSwarmService(['Spec' => ['TaskTemplate' => ['Resources' => [
                'Limits'       => ['NanoCPUs' => 1000000000, 'MemoryBytes' => 512 * self::MIB],
                'Reservations' => ['NanoCPUs' => 250000000, 'MemoryBytes' => 128 * self::MIB],
            ]]]])
        );
        $this->assertSame(
            self::reserved(null, 500000, null, 256 * self::MIB),
            ResourceMapper::fromContainerInspect(['HostConfig' => [
                'NanoCpus' => 0, 'CpuQuota' => 50000, 'CpuPeriod' => 0, 'Memory' => 256 * self::MIB,
                'MemoryReservation' => 0,
            ]])
        );
        $this->assertSame(self::reserved(), ResourceMapper::fromContainerInspect([]));
    }

    public function testEncodedReservationsAreReadBack(): void
    {
        $reserved = self::reserved(null, 500000, 64 * self::MIB);
        $this->assertSame($reserved, ResourceMapper::decode(ResourceMapper::encode($reserved)));
        $this->assertNull(ResourceMapper::decode(''));
    }

    public function testPodUsage(): void
    {
        $this->assertSame(
            ['boutique/api-1' => ['api' => ['cpu' => 35000, 'mem' => 110 * self::MIB]]],
            ResourceMapper::podUsage([[
                'metadata'   => ['name' => 'api-1', 'namespace' => 'boutique'],
                'containers' => [
                    ['name' => 'api', 'usage' => ['cpu' => '35m', 'memory' => '112640Ki']],
                    ['name' => 'sans-memoire', 'usage' => ['cpu' => '35m']],
                    'illisible',
                ],
            ]])
        );
    }

    public function testDockerSample(): void
    {
        $stats = [
            'read'         => '2026-12-28T08:00:00.500000000Z',
            'cpu_stats'    => ['cpu_usage' => ['total_usage' => 5000000000]],
            'memory_stats' => ['usage' => 100, 'stats' => ['inactive_file' => 30]],
        ];
        $sample = ResourceMapper::dockerSample($stats);
        $this->assertNotNull($sample);
        $this->assertSame([5000000000, 70], [$sample['cpu_total'], $sample['mem']]);
        $this->assertEqualsWithDelta(0.5, fmod($sample['read_at'], 1.0), 1e-6);

        // cgroup v1 : « cache ».
        $stats['memory_stats']['stats'] = ['cache' => 40];
        $this->assertSame(60, ResourceMapper::dockerSample($stats)['mem'] ?? null);
        // Conteneur arrêté, date illisible ou absente.
        $this->assertNull(ResourceMapper::dockerSample(['memory_stats' => []] + $stats));
        $this->assertNull(ResourceMapper::dockerSample(['read' => 'hier peut-être'] + $stats));
        $this->assertNull(ResourceMapper::dockerSample(['read' => null] + $stats));
    }

    public function testCpuBetweenTwoReadings(): void
    {
        // 30 s de processeur en 600 s : 0,05 cœur.
        $this->assertSame(50000, ResourceMapper::cpuBetween(1000, 0.0, 30000001000, 600.0));
        // Compteur reparti de zéro (redémarrage), relevés trop proches.
        $this->assertNull(ResourceMapper::cpuBetween(5000, 0.0, 10, 600.0));
        $this->assertNull(ResourceMapper::cpuBetween(0, 0.0, 10, 0.5));
    }

    /**
     * @return array<string, array{array<string, int|null>, array<string, mixed>|null, string}>
     */
    public static function verdicts(): array
    {
        $gib = 1024 * self::MIB;
        $large = self::reserved(1000000, 1000000, $gib, $gib);

        return [
            'surdimensionné'                => [$large, self::usage(100000, 700 * self::MIB), SizingRules::OVERSIZED],
            'mémoire seule surdimensionnée' => [$large, self::usage(900000, 100 * self::MIB), SizingRules::OVERSIZED],
            'juste au seuil'                => [$large, self::usage(500000, 512 * self::MIB), SizingRules::FIT],
            'au-dessus'                     => [$large, self::usage(1200000, 800 * self::MIB), SizingRules::ABOVE],
            'écart négligeable'             => [
                self::reserved(40000, null, 32 * self::MIB),
                self::usage(1000, self::MIB),
                SizingRules::FIT,
            ],
            'comparé à la limite'           => [
                self::reserved(null, 1000000),
                self::usage(100000, 0),
                SizingRules::OVERSIZED,
            ],
            'trop peu de mesures'           => [$large, self::usage(1, 1, 47), SizingRules::INSUFFICIENT],
            'durée trop courte'             => [$large, self::usage(1, 1, 90, 6), SizingRules::INSUFFICIENT],
            'jamais mesuré'                 => [$large, null, SizingRules::NO_MEASURE],
            'ni réservation ni limite'      => [self::reserved(), self::usage(1, 1), SizingRules::NO_REFERENCE],
        ];
    }

    /**
     * @param array{cpu_request: int|null, cpu_limit: int|null, mem_request: int|null, mem_limit: int|null} $reserved
     * @param array{samples: int, cpu_samples: int, cpu_avg: int|null, cpu_max: int|null, mem_avg: int, mem_max: int,
     *     first_at: string, last_at: string}|null $usage
     */
    #[DataProvider('verdicts')]
    public function testVerdict(array $reserved, ?array $usage, string $expected): void
    {
        $this->assertSame($expected, SizingRules::assess($reserved, $usage, self::SETTINGS)['status']);
    }

    public function testUnreadReservationsAreUnknown(): void
    {
        $this->assertSame(SizingRules::UNKNOWN, SizingRules::assess(null, null, self::SETTINGS)['status']);
        $this->assertSame('', SizingRules::limits(null));
        $this->assertSame(SizingRules::LIMITS_NONE, SizingRules::limits(self::reserved(100, null, 100)));
        $this->assertSame(SizingRules::LIMITS_PARTIAL, SizingRules::limits(self::reserved(null, 100)));
        $this->assertSame(SizingRules::LIMITS_FULL, SizingRules::limits(self::reserved(null, 100, null, 100)));
    }

    /**
     * @return array{cpu_request: int|null, cpu_limit: int|null, mem_request: int|null, mem_limit: int|null}
     */
    private static function reserved(
        ?int $cpuRequest = null,
        ?int $cpuLimit = null,
        ?int $memRequest = null,
        ?int $memLimit = null
    ): array {
        return [
            'cpu_request' => $cpuRequest,
            'cpu_limit'   => $cpuLimit,
            'mem_request' => $memRequest,
            'mem_limit'   => $memLimit,
        ];
    }

    /**
     * @return array{samples: int, cpu_samples: int, cpu_avg: int|null, cpu_max: int|null, mem_avg: int, mem_max: int,
     *     first_at: string, last_at: string}
     */
    private static function usage(int $cpu, int $mem, int $samples = 48, int $days = 7): array
    {
        return [
            'samples'     => $samples,
            'cpu_samples' => $samples,
            'cpu_avg'     => $cpu,
            'cpu_max'     => $cpu,
            'mem_avg'     => $mem,
            'mem_max'     => $mem,
            'first_at'    => '2026-12-01 08:00:00',
            'last_at'     => sprintf('2026-12-%02d 08:00:00', 1 + $days),
        ];
    }
}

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

use GlpiPlugin\Dockerinventory\Drift\ComposeFile;
use GlpiPlugin\Dockerinventory\Drift\DriftComparator;
use GlpiPlugin\Dockerinventory\Drift\StackDrift;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Comparaison de la stack déclarée et de ce qui tourne (#87). Données fictives.
 */
final class StackDriftTest extends TestCase
{
    private const A = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const B = 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    /**
     * @param list<string> $images
     * @return array{images: list<string>, replicas: int|null, running: int, one_shot: bool}
     */
    private static function actual(array $images, ?int $replicas = 1, int $running = 1, bool $oneShot = false): array
    {
        return ['images' => $images, 'replicas' => $replicas, 'running' => $running, 'one_shot' => $oneShot];
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, string}>
     */
    public static function comparisons(): iterable
    {
        yield 'identique' => ['image: a:1', self::actual(['a:1@' . self::A]), 'image ok, tag ok, replicas ok'];
        yield 'Docker Hub écrit en entier' => [
            'image: docker.io/library/a:1', self::actual(['a:1']), 'image ok, tag ok, replicas ok',
        ];
        yield 'autre tag' => ['image: a:1', self::actual(['a:2']), 'image ok, tag drift, replicas ok'];
        yield 'autre image' => ['image: a:1', self::actual(['r.test/a:1']), 'image drift, tag ok, replicas ok'];
        yield 'mise à jour bloquée' => [
            'image: a:1', self::actual(['a:1', 'a:0']), 'image ok, tag drift, replicas ok',
        ];
        yield 'image inconnue' => [
            'image: a:1', self::actual(['']), 'image unverified, tag unverified, replicas ok',
        ];
        yield 'empreinte identique' => [
            'image: "a@' . self::A . '"', self::actual(['a:1@' . self::A]), 'image ok, digest ok, replicas ok',
        ];
        yield 'autre empreinte' => [
            'image: "a@' . self::A . '"', self::actual(['a@' . self::B]), 'image ok, digest drift, replicas ok',
        ];
        yield 'empreinte inconnue' => [
            'image: "a@' . self::A . '"', self::actual(['a:1']), 'image ok, digest unverified, replicas ok',
        ];
        yield 'image construite' => ['build: .', self::actual(['a:1']), 'image unverified, replicas ok'];
        yield 'plus de réplicas' => ['image: a:1', self::actual(['a:1'], 2, 2), 'image ok, tag ok, replicas drift'];
        yield 'arrêté' => ['image: a:1', self::actual(['a:1'], 1, 0), 'image ok, tag ok, replicas drift'];
        yield 'tâche ponctuelle terminée' => [
            'image: a:1', self::actual(['a:1'], 1, 0, true), 'image ok, tag ok, replicas unverified',
        ];
        yield 'global' => [
            'image: a:1, deploy: {mode: global}', self::actual(['a:1'], null, 2), 'image ok, tag ok, replicas ok',
        ];
        yield 'global sans tâche' => [
            'image: a:1, deploy: {mode: global}', self::actual(['a:1'], null, 0),
            'image ok, tag ok, replicas unverified',
        ];
        yield 'global devenu répliqué' => [
            'image: a:1, deploy: {mode: global}', self::actual(['a:1']), 'image ok, tag ok, replicas drift',
        ];
        yield 'répliqué devenu global' => [
            'image: a:1', self::actual(['a:1'], null, 1), 'image ok, tag ok, replicas drift',
        ];
        yield 'tâche Swarm' => [
            'image: a:1, deploy: {mode: global-job}', self::actual(['a:1']), 'image ok, tag ok, replicas unverified',
        ];
        yield 'réplicas illisibles' => [
            "image: a:1, deploy: {replicas: '\${X}'}", self::actual(['a:1']), 'image ok, tag ok, replicas unverified',
        ];
    }

    /**
     * @param array{images: list<string>, replicas: int|null, running: int, one_shot: bool} $actual
     */
    #[DataProvider('comparisons')]
    public function testCompare(string $yaml, array $actual, string $expected): void
    {
        $file = ComposeFile::parse('services: {a: {' . $yaml . '}}', [], true);
        $this->assertNotNull($file);
        $items = DriftComparator::compare($file->services['a'], $actual);
        $this->assertSame($expected, implode(', ', array_map(
            static fn (array $item): string => $item['field'] . ' ' . $item['status'],
            $items
        )));
        foreach ($items as $item) {
            // Ce qui n'est pas vérifié dit pourquoi.
            $this->assertSame($item['status'] === DriftComparator::STATUS_UNVERIFIED, $item['reason'] !== '');
        }
        $this->assertSame(match (true) {
            str_contains($expected, 'drift')      => DriftComparator::STATUS_DRIFT,
            str_contains($expected, 'unverified') => DriftComparator::STATUS_UNVERIFIED,
            default                               => DriftComparator::STATUS_OK,
        }, DriftComparator::status($items));
    }

    public function testNothingComparedIsNeverCompliant(): void
    {
        $this->assertSame(DriftComparator::STATUS_UNVERIFIED, DriftComparator::status([]));
    }

    /**
     * @param array<string, mixed> $stack
     * @return array{StackDrift, string} Stack lue, et statut et raison du service « web ».
     */
    private function assess(array $stack, string $response, string $service = 'web'): array
    {
        $client = new PortainerClient('https://p.exemple.test', 'cle', static function (string $url) use ($response) {
            self::assertSame('https://p.exemple.test/api/stacks/7/file', $url);
            if (str_starts_with($response, 'HTTP')) {
                throw new \RuntimeException($response);
            }

            return $response;
        });
        $drift = new StackDrift($client, true);
        $drift->read($stack + ['Id' => 7, 'Name' => 'Boutique', 'Status' => 1]);
        $result = $drift->assess('boutique', $service, self::actual(['a:1']));
        $detail = json_decode($result['drift'], true);

        return [$drift, $result['drift_status'] . ' ' . $detail['reason']];
    }

    private static function file(string $yaml): string
    {
        return (string) json_encode(['StackFileContent' => $yaml]);
    }

    public function testFilesThatCannotBeReadAreNeverCompliant(): void
    {
        $good = self::file('services: {web: {image: a:1}}');
        $cases = [
            'ok '                          => [[], $good],
            'unverified deploying'         => [['Status' => 3], $good],
            'unverified several_files'     => [['AdditionalFiles' => ['b.yml']], $good],
            'unverified file_forbidden'    => [[], 'HTTP 403 returned'],
            'unverified file_unreadable'   => [[], 'HTTP 409 returned'],
            'unverified file_invalid'      => [[], self::file('texte')],
            'drift not_declared'           => [[], self::file('services: {api: {image: a:1}}')],
        ];
        foreach ($cases as $expected => [$stack, $response]) {
            $this->assertSame($expected, $this->assess($stack + ['AdditionalFiles' => null], $response)[1]);
        }
        $this->assertSame('unverified file_unreadable', $this->assess([], '{"message":"x"}')[1]);
        $included = self::file("include: [b.yml]\nservices: {api: {image: a:1}}");
        $this->assertSame('unverified several_files', $this->assess([], $included)[1]);
    }

    public function testStacksWithoutFile(): void
    {
        $drift = new StackDrift(new PortainerClient('https://p.exemple.test', 'cle', static fn (): string => ''), true);
        $this->assertStringContainsString('no_stack', $drift->assess('', 'x', self::actual(['a']))['drift']);
        $this->assertStringContainsString('external_stack', $drift->assess('x', 'x', self::actual(['a']))['drift']);
        $this->assertSame([], $drift->missing('x'));
    }

    public function testMissingServices(): void
    {
        $file = self::file('services: {web: {image: a:1}, api: {image: a}, un: {image: a, profiles: [p]}, '
            . 'zero: {image: a, deploy: {replicas: 0}}, partout: {image: a, deploy: {mode: global}}}');
        $this->assertSame(['api', 'partout'], $this->assess([], $file)[0]->missing('boutique'));
        // Stack arrêtée volontairement : rien ne manque.
        $this->assertSame([], $this->assess(['Status' => 2], $file)[0]->missing('boutique'));
    }

    public function testRunningImagesAndNames(): void
    {
        $task = static fn (string $state, string $image): array => [
            'ServiceID' => 's', 'Status' => ['State' => $state], 'Spec' => ['ContainerSpec' => ['Image' => $image]],
        ];
        $this->assertSame(['s' => ['a:1', 'a:2']], StackDrift::runningImages([
            $task('running', 'a:1'), $task('running', 'a:1'), $task('running', 'a:2'), $task('failed', 'a:3'), 'x',
        ]));
        $this->assertSame('web', StackDrift::shortName('boutique', 'boutique_web'));
        $this->assertSame('web', StackDrift::shortName('boutique', 'web'));
        $this->assertSame('_x', StackDrift::shortName('', '_x'));
    }
}

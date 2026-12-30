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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Fichier Compose réduit à l'image, l'étiquette et les réplicas (#87). Données fictives.
 */
final class ComposeFileTest extends TestCase
{
    private const VARIABLES = ['TAG' => '1.2.3', 'VIDE' => '', 'N' => '4', 'SECRET' => 'mot de passe'];

    /**
     * @return array<string, mixed>
     */
    private static function service(string $yaml, bool $swarm = true): array
    {
        $file = ComposeFile::parse("services:\n  app: {" . $yaml . '}', self::VARIABLES, $swarm);
        self::assertNotNull($file);

        return $file->services['app'];
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function images(): iterable
    {
        $digest = 'sha256:' . str_repeat('a', 64);
        yield 'tag' => ['nginx:1.27', 'nginx|1.27|'];
        yield 'sans tag : latest' => ['nginx', 'nginx|latest|'];
        yield 'registre avec port' => ['r.exemple.test:5000/a/b', 'r.exemple.test:5000/a/b|latest|'];
        yield 'empreinte' => ['nginx@' . $digest, 'nginx||' . $digest];
        yield 'variable' => ['app:${TAG}', 'app|1.2.3|'];
        yield 'variable sans accolades' => ['app:$TAG', 'app|1.2.3|'];
        yield 'défaut inutile' => ['app:${TAG:-9}', 'app|1.2.3|'];
        yield 'défaut' => ['app:${ABSENTE:-9}', 'app|9|'];
        yield 'défaut si vide' => ['app:${VIDE:-9}', 'app|9|'];
        yield 'défaut sans deux-points' => ['app:${ABSENTE-9}', 'app|9|'];
        yield 'valeur de remplacement' => ['app:1${TAG:+-alpine}', 'app|1-alpine|'];
        yield 'remplacement sans variable' => ['app:1${ABSENTE:+-alpine}', 'app|1|'];
        yield 'variable obligatoire présente' => ['app:${TAG:?absente}', 'app|1.2.3|'];
    }

    #[DataProvider('images')]
    public function testImageIsRead(string $image, string $expected): void
    {
        $service = self::service("image: '" . $image . "'");
        $this->assertSame($expected, implode('|', [$service['image'], $service['tag'], $service['digest']]));
        $this->assertSame('', $service['image_reason']);
        $this->assertSame(1, $service['replicas']);
        $this->assertSame('', $service['replicas_reason']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unreadableImages(): iterable
    {
        yield 'variable inconnue' => ["image: 'app:\${ABSENTE}'", ComposeFile::UNRESOLVED];
        yield 'variable obligatoire absente' => ["image: 'app:\${ABSENTE:?x}'", ComposeFile::UNRESOLVED];
        yield 'défauts imbriqués' => ["image: 'app:\${A:-\${B:-1}}'", ComposeFile::UNRESOLVED];
        yield 'dollar échappé' => ["image: 'app:\$\$TAG'", ComposeFile::UNRESOLVED];
        yield 'valeur qui n’est pas une image' => ["image: 'app:\${SECRET}'", ComposeFile::UNRESOLVED];
        yield 'identifiants dans l’adresse' => ["image: 'https://moi:secret@r.test/app:1'", ComposeFile::UNRESOLVED];
        yield 'liste' => ['image: [a, b]', ComposeFile::UNRESOLVED];
        yield 'étiquette YAML' => ["image: !reset 'x'", ComposeFile::UNRESOLVED];
        yield 'rien' => ['command: x', ComposeFile::UNRESOLVED];
        yield 'construite' => ['build: .', ComposeFile::BUILT];
        yield 'héritée' => ['extends: {service: base}', ComposeFile::EXTENDED];
    }

    #[DataProvider('unreadableImages')]
    public function testUnreadableImageKeepsAReasonAndNoValue(string $yaml, string $reason): void
    {
        $service = self::service($yaml);
        $this->assertSame($reason, $service['image_reason']);
        $this->assertSame('', $service['image'] . $service['tag'] . $service['digest']);
        $this->assertStringNotContainsString('secret', (string) json_encode($service));
    }

    /**
     * @return iterable<string, array{string, bool, string, int, string}>
     */
    public static function replicas(): iterable
    {
        yield 'par défaut' => ['image: a', true, 'replicated', 1, ''];
        yield 'deploy' => ['image: a, deploy: {replicas: 3}', true, 'replicated', 3, ''];
        yield 'variable' => ["image: a, deploy: {replicas: '\${N}'}", true, 'replicated', 4, ''];
        yield 'variable inconnue' => ["image: a, deploy: {replicas: '\${X}'}", true, 'replicated', 0, 'unresolved'];
        yield 'pas un nombre' => ['image: a, deploy: {replicas: beaucoup}', true, 'replicated', 0, 'unresolved'];
        yield 'global' => ['image: a, deploy: {mode: global}', true, 'global', 1, ''];
        yield 'tâche' => ['image: a, deploy: {mode: replicated-job}', true, 'job', 1, ''];
        yield 'mode inconnu' => ['image: a, deploy: {mode: autre}', true, 'replicated', 0, 'unresolved'];
        yield 'hérité' => ['image: a, extends: {service: b}', true, 'replicated', 1, 'extended'];
        yield 'scale ignoré par Swarm' => ['image: a, scale: 5', true, 'replicated', 1, ''];
        yield 'scale en Compose' => ['image: a, scale: 5, deploy: {replicas: 2}', false, 'replicated', 5, ''];
        yield 'global ignoré en Compose' => ['image: a, deploy: {mode: global}', false, 'replicated', 1, ''];
    }

    #[DataProvider('replicas')]
    public function testReplicas(string $yaml, bool $swarm, string $mode, int $replicas, string $reason): void
    {
        $service = self::service($yaml, $swarm);
        $this->assertSame(
            [$mode, $replicas, $reason],
            [$service['mode'], $service['replicas'], $service['replicas_reason']]
        );
    }

    public function testUnreadableFiles(): void
    {
        $tooBig = "services: {}\n" . str_repeat('#', 1048576);
        foreach (['', "a: [\nsecret", 'texte', 'services: texte', $tooBig] as $yaml) {
            $this->assertNull(ComposeFile::parse($yaml, [], true));
        }
    }

    public function testIncludeProfilesAndOddNames(): void
    {
        $file = ComposeFile::parse(
            "include: [autre.yml]\nservices: "
                . "{a: {image: x, profiles: [p]}, 'b<c>': {image: x}, d: texte, 1: {image: y}}",
            [],
            false
        );
        $this->assertNotNull($file);
        $this->assertFalse($file->complete);
        $this->assertSame(['a', '1'], array_map('strval', array_keys($file->services)));
        $this->assertTrue($file->services['a']['optional']);
    }
}

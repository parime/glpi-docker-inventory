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

use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\ImageSignature;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Signature d'une image d'après les accessoires de Harbor (#76) : une signature non lue n'est jamais
 * « sans signature ».
 */
final class ImageSignatureTest extends TestCase
{
    private const INDEX = 'sha256:1111';
    private const CHILD = 'sha256:2222';

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function artifacts(): iterable
    {
        $of = static fn (string ...$types): array => [
            'accessories' => array_map(static fn (string $type): array => ['type' => $type], $types),
        ];
        yield 'champ absent (Harbor avant 2.5)' => [[], ImageSignature::UNVERIFIED];
        yield 'liste vide de Harbor (null)' => [['accessories' => null], ImageSignature::NONE];
        yield 'liste vide' => [$of(), ImageSignature::NONE];
        yield 'cosign' => [$of('sbom.harbor', 'signature.cosign'), ImageSignature::COSIGN];
        yield 'Notation' => [$of('signature.notation'), ImageSignature::NOTATION];
        yield 'les deux' => [$of('signature.notation', 'signature.cosign'), ImageSignature::COSIGN_NOTATION];
        yield 'SBOM et accélérateur' => [$of('sbom.harbor', 'accelerator.nydus'), ImageSignature::NONE];
        yield 'nature inconnue de Harbor' => [$of('subject.accessory'), ImageSignature::UNVERIFIED];
        yield 'nature inconnue et cosign' => [$of('subject.accessory', 'signature.cosign'), ImageSignature::COSIGN];
        yield 'accessoire illisible' => [['accessories' => ['?', []]], ImageSignature::NONE];
        yield 'Harbor 2.8, Notary v1 non lu' => [
            ['accessories' => null, 'tags' => [['name' => '1.0', 'signed' => false]]], ImageSignature::UNVERIFIED,
        ];
        yield 'Harbor récent, avec tag' => [
            ['accessories' => null, 'tags' => [['name' => '1.0']]], ImageSignature::NONE,
        ];
    }

    /**
     * @param array<string, mixed> $artifact
     */
    #[DataProvider('artifacts')]
    public function testFromArtifact(array $artifact, string $expected): void
    {
        $this->assertSame($expected, ImageSignature::fromArtifact($artifact));
    }

    public function testOnlyTheDigestProvesTheDeployedImage(): void
    {
        $signed = [self::artifact(self::INDEX, ImageSignature::COSIGN)];
        foreach (
            [
                HarborLinker::METHOD_TAG                => ImageSignature::REASON_DIGEST_UNKNOWN,
                HarborLinker::METHOD_TAG_DIGEST_DIFFERS => ImageSignature::REASON_DIGEST_DIFFERS,
                ''                                      => ImageSignature::REASON_NOT_IN_HARBOR,
            ] as $method => $reason
        ) {
            $this->assertSame(
                ['status' => ImageSignature::UNVERIFIED, 'reason' => $reason],
                ImageSignature::ofDeployed(self::INDEX, $method, $signed)
            );
        }
        $this->assertSame(ImageSignature::COSIGN, self::deployed(self::INDEX, $signed));
        $this->assertSame(ImageSignature::COSIGN, self::deployed(' SHA256:1111 ', $signed));
    }

    public function testIndexSignatureCoversItsImages(): void
    {
        $children = [self::CHILD];
        $signedIndex = self::artifact(self::INDEX, ImageSignature::NOTATION, $children);
        $unsignedIndex = self::artifact(self::INDEX, ImageSignature::NONE, $children);
        $unreadIndex = self::artifact(self::INDEX, ImageSignature::UNVERIFIED, $children);
        $unsignedChild = self::artifact(self::CHILD, ImageSignature::NONE);

        $this->assertSame(ImageSignature::NOTATION, self::deployed(self::CHILD, [$signedIndex]));
        $this->assertSame(ImageSignature::NOTATION, self::deployed(self::CHILD, [$unsignedChild, $signedIndex]));
        // Image d'un index non signé, absente de la liste : sa propre signature n'a pas été lue.
        $this->assertSame(ImageSignature::UNVERIFIED, self::deployed(self::CHILD, [$unsignedIndex]));
        $this->assertSame(ImageSignature::UNVERIFIED, self::deployed(self::CHILD, [$unsignedChild, $unreadIndex]));
        $this->assertSame(ImageSignature::NONE, self::deployed(self::CHILD, [$unsignedChild, $unsignedIndex]));
        $this->assertSame(ImageSignature::NONE, self::deployed(self::INDEX, [$unsignedIndex]));
        $this->assertSame(ImageSignature::UNVERIFIED, self::deployed(self::INDEX, [$unreadIndex]));
    }

    /**
     * @param list<string> $children
     * @return array{digest: string, child_digests: list<string>, signature: string}
     */
    private static function artifact(string $digest, string $signature, array $children = []): array
    {
        return ['digest' => $digest, 'child_digests' => $children, 'signature' => $signature];
    }

    /**
     * @param list<array{digest: string, child_digests: list<string>, signature: string}> $artifacts
     */
    private static function deployed(string $digest, array $artifacts): string
    {
        return ImageSignature::ofDeployed($digest, HarborLinker::METHOD_DIGEST, $artifacts)['status'];
    }
}

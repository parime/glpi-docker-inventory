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

namespace GlpiPlugin\Dockerinventory\Harbor;

/**
 * Signature d'une image, lue dans Harbor (#76). Fonctions pures, sans GLPI.
 *
 * Source : champ « accessories » des artefacts (GET .../artifacts?with_accessory=true, Harbor 2.5 et
 * plus), type de chaque accessoire :
 * https://github.com/goharbor/harbor/blob/main/api/v2.0/swagger.yaml (définitions Artifact, Accessory)
 * https://github.com/goharbor/harbor/blob/main/src/pkg/accessory/model/accessory.go (types)
 * https://goharbor.io/docs/2.14.0/working-with-projects/working-with-images/sign-images/
 *
 * Harbor dit qu'une signature est présente ; ni lui ni le plugin ne contrôlent ici qui a signé. Tout ce
 * qui n'a pas pu être lu est « non vérifié », jamais « sans signature ».
 */
final class ImageSignature
{
    /** Signature non lue (valeur par défaut en base). */
    public const UNVERIFIED = '';
    /** Lue : Harbor ne connaît aucune signature. */
    public const NONE = 'none';
    public const COSIGN = 'cosign';
    public const NOTATION = 'notation';
    public const COSIGN_NOTATION = 'cosign_notation';

    public const SIGNED = [self::COSIGN, self::NOTATION, self::COSIGN_NOTATION];

    private const ACCESSORY_COSIGN = 'signature.cosign';
    private const ACCESSORY_NOTATION = 'signature.notation';
    /**
     * Accessoire dont Harbor n'a pas reconnu la nature : peut être une signature (Notation avant
     * Harbor 2.9, nouveau format de cosign avant Harbor 2.15).
     */
    private const ACCESSORY_UNKNOWN = 'subject.accessory';

    /** Pourquoi la signature de l'image déployée n'est pas vérifiée. */
    public const REASON_NOT_IN_HARBOR = 'not_in_harbor';
    public const REASON_DIGEST_UNKNOWN = 'digest_unknown';
    public const REASON_DIGEST_DIFFERS = 'digest_differs';
    public const REASON_NOT_READ = 'not_read';

    /**
     * @param array<mixed> $artifact Élément de GET .../artifacts.
     */
    public static function fromArtifact(array $artifact): string
    {
        // Harbor renvoie null pour une liste vide ; champ absent : version qui ne le connaît pas.
        if (!array_key_exists('accessories', $artifact)) {
            return self::UNVERIFIED;
        }
        $types = [];
        foreach (is_array($artifact['accessories']) ? $artifact['accessories'] : [] as $accessory) {
            $types[] = is_array($accessory) ? ($accessory['type'] ?? null) : null;
        }
        $cosign = in_array(self::ACCESSORY_COSIGN, $types, true);
        $notation = in_array(self::ACCESSORY_NOTATION, $types, true);

        return match (true) {
            $cosign && $notation => self::COSIGN_NOTATION,
            $cosign              => self::COSIGN,
            $notation            => self::NOTATION,
            in_array(self::ACCESSORY_UNKNOWN, $types, true), self::hasLegacySignedField($artifact) => self::UNVERIFIED,
            default              => self::NONE,
        };
    }

    /**
     * Signature de l'image qui tourne. Seule l'empreinte prouve que l'image signée est celle qui est
     * déployée. La signature d'un index multi-plateforme couvre ses images ; l'inverse n'est pas vrai :
     * une image d'un index non signé peut avoir sa propre signature, que la liste des artefacts ne
     * donne pas.
     *
     * @param string $method Rattachement (HarborLinker::METHOD_*), chaîne vide sans artefact.
     * @param list<array{digest: string, child_digests: list<string>, signature: string}> $artifacts
     *     Artefacts actifs du dépôt de l'image.
     * @return array{status: string, reason: string} Raison vide quand la signature a été lue.
     */
    public static function ofDeployed(string $digest, string $method, array $artifacts): array
    {
        if ($method !== HarborLinker::METHOD_DIGEST) {
            return ['status' => self::UNVERIFIED, 'reason' => match ($method) {
                HarborLinker::METHOD_TAG                => self::REASON_DIGEST_UNKNOWN,
                HarborLinker::METHOD_TAG_DIGEST_DIFFERS => self::REASON_DIGEST_DIFFERS,
                default                                 => self::REASON_NOT_IN_HARBOR,
            }];
        }
        $digest = strtolower(trim($digest));
        $own = self::UNVERIFIED;
        $unreadIndex = false;
        foreach ($artifacts as $artifact) {
            $isOwn = $artifact['digest'] === $digest;
            if (!$isOwn && !in_array($digest, $artifact['child_digests'], true)) {
                continue;
            }
            if (in_array($artifact['signature'], self::SIGNED, true)) {
                return ['status' => $artifact['signature'], 'reason' => ''];
            }
            if ($isOwn) {
                $own = $artifact['signature'];
            } elseif ($artifact['signature'] === self::UNVERIFIED) {
                $unreadIndex = true;
            }
        }

        return $own === self::NONE && !$unreadIndex
            ? ['status' => self::NONE, 'reason' => '']
            : ['status' => self::UNVERIFIED, 'reason' => self::REASON_NOT_READ];
    }

    /**
     * Harbor jusqu'à la 2.8 : champ « signed » des tags (Notary v1), que le plugin ne demande pas.
     * Une image sans accessoire de signature peut donc y être signée.
     *
     * @param array<mixed> $artifact
     */
    private static function hasLegacySignedField(array $artifact): bool
    {
        foreach (is_array($artifact['tags'] ?? null) ? $artifact['tags'] : [] as $tag) {
            if (is_array($tag) && array_key_exists('signed', $tag)) {
                return true;
            }
        }

        return false;
    }
}

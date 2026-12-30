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

namespace GlpiPlugin\Dockerinventory;

use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\ImageSignature;
use GlpiPlugin\Dockerinventory\Score\HealthScore;
use GlpiPlugin\Dockerinventory\Version\VersionLinker;

/**
 * Provenance de l'image d'un service (#76) : registre maîtrisé ou non, tag précis ou mobile, signature
 * lue dans Harbor. Libellés et constats, à partir des données déjà relevées ; aucun appel extérieur.
 *
 * @phpstan-type Info array{label: string, color: string, icon: string, help: string}
 * @phpstan-type Provenance array{provenance: Info, provenance_code: string, tag_level: string,
 *     moving_tag: Info|null, signature: Info, signature_code: string, digest: string, short_digest: string,
 *     findings: list<string>}
 */
final class ImageProvenance
{
    /** Constats, et filtres de la page des images. */
    public const UNMANAGED = 'unmanaged';
    public const MOVING_TAG = 'moving_tag';
    public const UNSIGNED = 'unsigned';
    /** Donnée absente, pas un défaut : filtre seulement, jamais dans les constats à traiter. */
    public const SIGNATURE_UNVERIFIED = 'signature_unverified';

    /**
     * @param array{image: string, tag: string, digest: string} $service
     * @param array{signature: array{status: string, reason: string}, ...} $link HarborArtifact::linkService().
     * @param list<string> $managed Registres maîtrisés.
     * @return Provenance
     */
    public static function present(array $service, array $link, array $managed): array
    {
        $registry = HarborLinker::provenance($service['image'], $managed);
        $level = ServiceScore::tagLevel($service['tag'], $service['digest']);
        $signature = $link['signature'];
        $moving = self::movingTagInfo($level);
        $findings = array_keys(array_filter([
            self::UNMANAGED            => $registry === HarborLinker::PROVENANCE_UNMANAGED,
            self::MOVING_TAG           => $moving !== null,
            self::UNSIGNED             => $signature['status'] === ImageSignature::NONE,
            self::SIGNATURE_UNVERIFIED => $signature['status'] === ImageSignature::UNVERIFIED,
        ]));

        return [
            'provenance'      => HarborArtifact::provenanceInfos()[$registry],
            'provenance_code' => $registry,
            'tag_level'       => $level,
            'moving_tag'      => $moving,
            'signature'       => self::signatureInfo($signature['status'], $signature['reason']),
            'signature_code'  => $signature['status'],
            'digest'          => $service['digest'],
            'short_digest'    => VersionLinker::shortDigest($service['digest']),
            'findings'        => $findings,
        ];
    }

    /**
     * Badge d'un tag qui peut désigner une autre image demain ; null pour une version précise ou un tag
     * inconnu.
     *
     * @return Info|null
     */
    private static function movingTagInfo(string $level): ?array
    {
        if (!in_array($level, [HealthScore::LEVEL_LATEST, HealthScore::LEVEL_UNVERSIONED], true)) {
            return null;
        }

        return [
            'label' => ServiceScore::levelLabel(HealthScore::TAG, $level),
            'color' => 'warning',
            'icon'  => 'ti ti-tag',
            'help'  => __(
                'Ce tag peut désigner une autre image demain : déployer un numéro de version précis.',
                'dockerinventory'
            ),
        ];
    }

    /**
     * @return Info
     */
    public static function signatureInfo(string $status, string $reason = ''): array
    {
        if ($status === ImageSignature::NONE) {
            return [
                'label' => __('Sans signature', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-writing-off',
                'help'  => __(
                    'Harbor ne connaît aucune signature cosign ou Notation pour cette image.',
                    'dockerinventory'
                ),
            ];
        }
        $tools = [
            ImageSignature::COSIGN          => 'cosign',
            ImageSignature::NOTATION        => 'Notation',
            ImageSignature::COSIGN_NOTATION => 'cosign, Notation',
        ];
        if (isset($tools[$status])) {
            return [
                'label' => sprintf(__('Signée (%s)', 'dockerinventory'), $tools[$status]),
                'color' => 'success',
                'icon'  => 'ti ti-writing-sign',
                'help'  => __(
                    'Signature présente dans Harbor. Le plugin ne contrôle pas qui a signé.',
                    'dockerinventory'
                ),
            ];
        }

        return [
            'label' => __('Signature : non vérifié', 'dockerinventory'),
            'color' => 'secondary',
            'icon'  => 'ti ti-help-circle',
            'help'  => match ($reason) {
                ImageSignature::REASON_NOT_IN_HARBOR  => __(
                    'Image absente de Harbor : sa signature n’a pas été lue.',
                    'dockerinventory'
                ),
                ImageSignature::REASON_DIGEST_UNKNOWN => __(
                    'Empreinte déployée inconnue : rien ne prouve que l’image qui tourne est celle de Harbor.',
                    'dockerinventory'
                ),
                ImageSignature::REASON_DIGEST_DIFFERS => __(
                    'L’image qui tourne n’a pas la même empreinte que celle de Harbor.',
                    'dockerinventory'
                ),
                default                               => __(
                    'Harbor n’a pas donné d’information sûre : lecture à venir, version ancienne ou format inconnu.',
                    'dockerinventory'
                ),
            },
        ];
    }

    /**
     * Filtres de la page des images, avec leur compteur.
     *
     * @return array<string, Info>
     */
    public static function findingInfos(): array
    {
        return [
            self::UNMANAGED            => [
                'help' => __('Images qui ne viennent d’aucun registre maîtrisé.', 'dockerinventory'),
            ] + HarborArtifact::provenanceInfos()[HarborLinker::PROVENANCE_UNMANAGED],
            self::MOVING_TAG           => [
                'label' => __('Tag mobile', 'dockerinventory'),
                'color' => 'warning',
                'icon'  => 'ti ti-tag',
                'help'  => __('Images déployées par « latest » ou un tag sans numéro de version.', 'dockerinventory'),
            ],
            self::UNSIGNED             => self::signatureInfo(ImageSignature::NONE),
            self::SIGNATURE_UNVERIFIED => [
                'help' => __(
                    'Images dont la signature n’a pas pu être lue : ce n’est pas un défaut constaté.',
                    'dockerinventory'
                ),
            ] + self::signatureInfo(ImageSignature::UNVERIFIED),
        ];
    }
}

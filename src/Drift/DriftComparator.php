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

namespace GlpiPlugin\Dockerinventory\Drift;

use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;

/**
 * Comparaison entre ce que déclare le fichier de la stack et ce qui tourne (#87) : image, étiquette,
 * empreinte (si elle est déclarée) et réplicas. Calcul pur, sans base ni réseau. Une seule différence
 * suffit pour une dérive ; sans différence, une seule valeur illisible suffit pour « non vérifié ».
 *
 * @phpstan-import-type Declared from ComposeFile
 * @phpstan-type Item array{field: string, status: string, expected: string, actual: string, reason: string}
 * @phpstan-type Actual array{images: list<string>, replicas: int|null, running: int, one_shot: bool}
 */
final class DriftComparator
{
    public const STATUS_DRIFT = 'drift';
    public const STATUS_UNVERIFIED = 'unverified';
    public const STATUS_OK = 'ok';

    public const STATUSES = [self::STATUS_DRIFT, self::STATUS_UNVERIFIED, self::STATUS_OK];

    public const FIELD_IMAGE = 'image';
    public const FIELD_TAG = 'tag';
    public const FIELD_DIGEST = 'digest';
    public const FIELD_REPLICAS = 'replicas';

    /** L'image ou l'empreinte de ce qui tourne n'est pas connue. */
    public const ACTUAL_UNKNOWN = 'actual_unknown';

    /** Service global sans tâche : aucun nœud admissible, ou arrêt ; impossible à distinguer. */
    public const GLOBAL_IDLE = 'global_idle';

    /** Arrêté sans redémarrage automatique : tâche terminée ou arrêt ; impossible à distinguer. */
    public const ONE_SHOT = 'one_shot';

    /**
     * @param Declared $declared
     * @param Actual $actual
     * @return list<Item>
     */
    public static function compare(array $declared, array $actual): array
    {
        $items = [];
        if ($declared['image_reason'] !== '') {
            $items[] = self::item(self::FIELD_IMAGE, self::STATUS_UNVERIFIED, '', self::join(
                array_map(self::shortReference(...), $actual['images'])
            ), $declared['image_reason']);
        } else {
            $running = array_map(PortainerMapper::parseImage(...), $actual['images']);
            foreach ([self::FIELD_IMAGE, self::FIELD_TAG, self::FIELD_DIGEST] as $field) {
                // Tag ou empreinte absents du fichier : rien à comparer.
                if ($declared[$field] !== '') {
                    $items[] = self::compareImageField($field, $declared[$field], array_column($running, $field));
                }
            }
        }
        $items[] = self::compareReplicas($declared, $actual);

        return $items;
    }

    /**
     * @param list<Item> $items
     */
    public static function status(array $items): string
    {
        $statuses = array_column($items, 'status');
        if (in_array(self::STATUS_DRIFT, $statuses, true)) {
            return self::STATUS_DRIFT;
        }

        return $items === [] || in_array(self::STATUS_UNVERIFIED, $statuses, true)
            ? self::STATUS_UNVERIFIED : self::STATUS_OK;
    }

    /**
     * @param array<string> $actual
     * @return Item
     */
    private static function compareImageField(string $field, string $expected, array $actual): array
    {
        $normalize = $field === self::FIELD_IMAGE
            ? PortainerMapper::normalizeRepository(...)
            : static fn (string $value): string => $value;
        $different = array_filter(
            $actual,
            static fn (string $value): bool => $value !== '' && $normalize($value) !== $normalize($expected)
        );
        if ($different !== []) {
            return self::item($field, self::STATUS_DRIFT, $expected, self::join($actual));
        }
        if ($actual === [] || in_array('', $actual, true)) {
            return self::item(
                $field,
                self::STATUS_UNVERIFIED,
                $expected,
                self::join($actual),
                self::ACTUAL_UNKNOWN
            );
        }

        return self::item($field, self::STATUS_OK, $expected, self::join($actual));
    }

    /**
     * @param Declared $declared
     * @param Actual $actual
     * @return Item
     */
    private static function compareReplicas(array $declared, array $actual): array
    {
        $running = $actual['running'];
        $wanted = $actual['replicas'];
        $observed = $wanted === null ? sprintf('%d (global)', $running) : sprintf('%d / %d', $running, $wanted);
        if ($declared['replicas_reason'] !== '') {
            return self::item(
                self::FIELD_REPLICAS,
                self::STATUS_UNVERIFIED,
                '',
                $observed,
                $declared['replicas_reason']
            );
        }
        $isGlobal = $declared['mode'] === ComposeFile::MODE_GLOBAL;
        $expected = $isGlobal ? 'global' : (string) $declared['replicas'];
        $reason = '';
        if ($declared['mode'] === ComposeFile::MODE_JOB) {
            $reason = self::ONE_SHOT;
        } elseif ($isGlobal !== ($wanted === null) || (!$isGlobal && $wanted !== $declared['replicas'])) {
            return self::item(self::FIELD_REPLICAS, self::STATUS_DRIFT, $expected, $observed);
        } elseif ($isGlobal && $running === 0) {
            $reason = self::GLOBAL_IDLE;
        } elseif ($wanted !== null && $running < $wanted) {
            if (!$actual['one_shot']) {
                return self::item(self::FIELD_REPLICAS, self::STATUS_DRIFT, $expected, $observed);
            }
            $reason = self::ONE_SHOT;
        }

        return self::item(
            self::FIELD_REPLICAS,
            $reason === '' ? self::STATUS_OK : self::STATUS_UNVERIFIED,
            $expected,
            $observed,
            $reason
        );
    }

    /**
     * @return Item
     */
    private static function item(
        string $field,
        string $status,
        string $expected,
        string $actual,
        string $reason = ''
    ): array {
        return [
            'field'    => $field,
            'status'   => $status,
            'expected' => $expected,
            'actual'   => $actual,
            'reason'   => $reason,
        ];
    }

    private static function shortReference(string $reference): string
    {
        return explode('@', $reference)[0];
    }

    /**
     * @param array<string> $values
     */
    private static function join(array $values): string
    {
        $known = array_filter($values, static fn (string $value): bool => $value !== '');

        return implode(', ', array_unique($known));
    }
}

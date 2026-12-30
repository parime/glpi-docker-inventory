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

namespace GlpiPlugin\Dockerinventory\License;

/**
 * Licence d'un composant telle que son SBOM la donne (#77), comparée à une liste de licences à
 * surveiller. Fonctions pures, sans GLPI.
 *
 * Expressions composées : annexe D de SPDX 2.3
 * (https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/) : identifiant, « + »,
 * LicenseRef-, WITH, AND, OR et parenthèses ; priorité « + », WITH, AND puis OR.
 *
 * Rien n'est deviné : seul le texte fourni est comparé, sans avis sur ce qu'une licence permet.
 *
 * @phpstan-type License array{text: string, items: list<string>, names: array<string, string>, origin: string}
 * @phpstan-type Node array{op: string, id?: string, nodes?: list<array<string, mixed>>}
 */
final class LicenseExpression
{
    /** Aucune licence surveillée. */
    public const NONE = '';
    /** Une licence surveillée s'applique, quel que soit le choix fait. */
    public const APPLIES = 'applies';
    /** Le composant propose un choix (OR) dont une branche ne comprend aucune licence surveillée. */
    public const CHOICE = 'choice';
    /** Une licence surveillée est citée, sans que le SBOM dise comment elle se combine aux autres. */
    public const UNCLEAR = 'unclear';

    public const LEVELS = [self::APPLIES, self::UNCLEAR, self::CHOICE];

    /** Origine : licence conclue par l'outil d'analyse, ou déclarée par l'auteur du composant. */
    public const ORIGIN_CONCLUDED = 'concluded';
    public const ORIGIN_DECLARED = 'declared';

    private const RANKS = [self::NONE => 0, self::CHOICE => 1, self::UNCLEAR => 2, self::APPLIES => 3];

    /** Au-delà, l'expression n'est pas analysée (jamais atteint par une licence réelle). */
    private const MAX_TOKENS = 2000;
    private const MAX_DEPTH = 50;

    /**
     * Niveau d'une licence face aux motifs surveillés.
     *
     * @param License $license
     * @param list<string> $watched
     */
    public static function level(array $license, array $watched): string
    {
        if ($watched === []) {
            return self::NONE;
        }
        $levels = [];
        foreach ($license['items'] as $item) {
            $levels[] = self::itemLevel($item, $license['names'], $watched);
        }
        $found = array_values(array_unique($levels));
        if (count($found) <= 1) {
            return $found[0] ?? self::NONE;
        }

        // Plusieurs licences sans relation connue, dont une partie seulement est surveillée.
        return self::UNCLEAR;
    }

    /**
     * Vrai si l'une des valeurs n'est pas une expression SPDX (nom libre).
     *
     * @param License $license
     */
    public static function isFreeText(array $license): bool
    {
        foreach ($license['items'] as $item) {
            if (self::parse($item) === null) {
                return true;
            }
        }

        return false;
    }

    /**
     * Le motif désigne-t-il ce texte ? « * » remplace n'importe quelle suite de caractères ; la casse
     * est ignorée, comme pour les identifiants SPDX.
     */
    public static function matches(string $text, string $pattern): bool
    {
        $regex = str_replace('\*', '.*', preg_quote($pattern, '~'));

        return preg_match('~^' . $regex . '$~isu', $text) === 1;
    }

    /**
     * Arbre d'une expression, null si le texte n'en est pas une.
     *
     * @return Node|null
     */
    public static function parse(string $expression): ?array
    {
        // Séparateurs, parenthèses et mots : tout autre caractère rend l'expression invalide.
        if (preg_match_all('/\G\s*([()]|[A-Za-z0-9.:+-]+)/', $expression, $matches) === false) {
            return null;
        }
        $tokens = $matches[1];
        if (
            $tokens === [] || count($tokens) > self::MAX_TOKENS
            || trim(substr($expression, strlen(implode('', $matches[0])))) !== ''
        ) {
            return null;
        }
        $position = 0;
        $node = self::parseOr($tokens, $position, 0);

        return $node !== null && $position === count($tokens) ? $node : null;
    }

    /**
     * @param array<string, string> $names Nom donné par le SBOM à chaque LicenseRef-.
     * @param list<string> $watched
     */
    private static function itemLevel(string $item, array $names, array $watched): string
    {
        $tree = self::parse($item);
        if ($tree !== null) {
            return self::nodeLevel($tree, $names, $watched);
        }
        if (self::isWatched([$item], $watched)) {
            return self::APPLIES;
        }
        // Texte libre : un identifiant surveillé cité au milieu d'une phrase est « à vérifier ».
        $words = preg_split('/[^A-Za-z0-9.+-]+/', $item, -1, PREG_SPLIT_NO_EMPTY);

        return self::isWatched($words === false ? [] : $words, $watched) ? self::UNCLEAR : self::NONE;
    }

    /**
     * @param array<string, mixed> $node
     * @param array<string, string> $names
     * @param list<string> $watched
     */
    private static function nodeLevel(array $node, array $names, array $watched): string
    {
        if ($node['op'] === 'ID') {
            $id = (string) $node['id'];
            $base = explode(' ', $id)[0];

            return self::isWatched(
                array_filter([$id, $base, rtrim($base, '+'), $names[$base] ?? ''], static fn ($t) => $t !== ''),
                $watched
            ) ? self::APPLIES : self::NONE;
        }
        $ranks = [];
        foreach ($node['nodes'] as $child) {
            $ranks[] = self::RANKS[self::nodeLevel($child, $names, $watched)];
        }
        $rank = max($ranks);
        if ($node['op'] === 'OR' && $rank > 0) {
            // Une branche sans licence surveillée suffit à laisser le choix.
            $rank = max(min($ranks), self::RANKS[self::CHOICE]);
        }

        return (string) array_search($rank, self::RANKS, true);
    }

    /**
     * @param array<string> $texts
     * @param list<string> $watched
     */
    private static function isWatched(array $texts, array $watched): bool
    {
        foreach ($texts as $text) {
            foreach ($watched as $pattern) {
                if (self::matches($text, $pattern)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<string> $tokens
     * @return Node|null
     */
    private static function parseOr(array $tokens, int &$position, int $depth): ?array
    {
        return self::parseList($tokens, $position, 'OR', static function () use ($tokens, &$position, $depth): ?array {
            return self::parseList($tokens, $position, 'AND', static function () use ($tokens, &$position, $depth) {
                return self::parseAtom($tokens, $position, $depth);
            });
        });
    }

    /**
     * Suite d'éléments séparés par un opérateur.
     *
     * @param list<string> $tokens
     * @param callable(): (array<string, mixed>|null) $next
     * @return Node|null
     */
    private static function parseList(array $tokens, int &$position, string $operator, callable $next): ?array
    {
        $nodes = [];
        do {
            $node = $next();
            if ($node === null) {
                return null;
            }
            $nodes[] = $node;
            $more = self::isOperator($tokens[$position] ?? '', $operator);
            $position += $more ? 1 : 0;
        } while ($more);

        return count($nodes) === 1 ? $nodes[0] : ['op' => $operator, 'nodes' => $nodes];
    }

    /**
     * @param list<string> $tokens
     * @return Node|null
     */
    private static function parseAtom(array $tokens, int &$position, int $depth): ?array
    {
        $token = $tokens[$position] ?? '';
        if ($token === '(') {
            if ($depth >= self::MAX_DEPTH) {
                return null;
            }
            $position++;
            $node = self::parseOr($tokens, $position, $depth + 1);
            if ($node === null || ($tokens[$position] ?? '') !== ')') {
                return null;
            }
            $position++;

            return $node;
        }
        if (!self::isIdentifier($token)) {
            return null;
        }
        $position++;
        if (self::isOperator($tokens[$position] ?? '', 'WITH')) {
            $exception = $tokens[$position + 1] ?? '';
            if (!self::isIdentifier($exception)) {
                return null;
            }
            $position += 2;
            $token .= ' WITH ' . $exception;
        }

        return ['op' => 'ID', 'id' => $token];
    }

    /**
     * Opérateurs en majuscules (SPDX 2.3) ; en minuscules, admis depuis SPDX 3.0.
     */
    private static function isOperator(string $token, string $operator): bool
    {
        return $token === $operator || $token === strtolower($operator);
    }

    private static function isIdentifier(string $token): bool
    {
        return !in_array(strtoupper($token), ['', '(', ')', 'AND', 'OR', 'WITH'], true)
            && preg_match('/^[A-Za-z0-9][A-Za-z0-9.:-]*\+?$/', $token) === 1;
    }
}

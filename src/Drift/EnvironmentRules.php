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

use Config;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;

/**
 * Environnement (production, recette...) d'un service (#87), dans cet ordre : étiquette Docker lue sur
 * le service ou ses conteneurs ; sinon première règle de la configuration du plugin qui correspond au
 * nom de la stack, de l'environnement Portainer ou de la connexion ; sinon environnement de
 * l'application GLPI. Sans rien de tout cela, il est inconnu : jamais deviné d'après un nom.
 *
 * Règle : « motif = nom de l'environnement », une par ligne, « * » remplaçant n'importe quel texte. Une
 * règle s'applique aussi à la valeur de l'étiquette (« prod = Production »).
 *
 * Étiquettes lues par défaut : « environment » et « env », d'usage courant, et celles des conventions
 * OpenTelemetry : https://opentelemetry.io/docs/specs/semconv/resource/deployment-environment/
 *
 * @phpstan-type Rule array{pattern: string, environment: string}
 * @phpstan-type Resolved array{name: string, source: string, tokens: list<string>, base: string|null}
 */
final class EnvironmentRules
{
    public const NAME_RULES = 'environment_rules';
    public const NAME_LABELS = 'environment_labels';

    public const DEFAULT_LABELS = ['environment', 'env', 'deployment.environment.name', 'deployment.environment'];

    public const SOURCE_LABEL = 'label';
    public const SOURCE_RULE = 'rule';
    public const SOURCE_APPLIANCE = 'appliance';
    public const SOURCE_NONE = '';

    private const MAX_LINES = 100;
    private const MAX_LENGTH = 100;

    /** @var array{labels: list<string>, rules: list<Rule>}|null */
    private static ?array $cache = null;

    /**
     * Lit la configuration, que save() modifie : PHPStan ne doit pas mémoriser la valeur.
     *
     * @phpstan-impure
     * @return array{labels: list<string>, rules: list<Rule>}
     */
    public static function get(): array
    {
        if (self::$cache === null) {
            $values = Config::getConfigurationValues(Settings::CONTEXT, [self::NAME_RULES, self::NAME_LABELS]);
            self::$cache = [
                'labels' => self::parseLabels((string) ($values[self::NAME_LABELS] ?? '')) ?: self::DEFAULT_LABELS,
                'rules'  => self::parseRules((string) ($values[self::NAME_RULES] ?? '')) ?? [],
            ];
        }

        return self::$cache;
    }

    /**
     * Enregistre les règles et les étiquettes ; refuse le tout si une règle est mal écrite.
     */
    public static function save(string $rules, string $labels): bool
    {
        $parsed = self::parseRules($rules);
        if ($parsed === null) {
            return false;
        }
        Config::setConfigurationValues(Settings::CONTEXT, [
            self::NAME_RULES  => self::rulesText($parsed),
            self::NAME_LABELS => implode("\n", self::parseLabels($labels)),
        ]);
        self::$cache = null;

        return true;
    }

    public static function uninstall(): void
    {
        Config::deleteConfigurationValues(Settings::CONTEXT, [self::NAME_RULES, self::NAME_LABELS]);
        self::$cache = null;
    }

    /**
     * @param list<Rule> $rules
     */
    public static function rulesText(array $rules): string
    {
        return implode("\n", array_map(
            static fn (array $rule): string => $rule['pattern'] . ' = ' . $rule['environment'],
            $rules
        ));
    }

    /**
     * @return list<Rule>|null Null si une ligne n'est pas une règle.
     */
    public static function parseRules(string $text): ?array
    {
        $rules = [];
        foreach (self::lines($text) as $line) {
            $rule = self::parseRule($line);
            if ($rule === null || count($rules) >= self::MAX_LINES) {
                return null;
            }
            $rules[] = $rule;
        }

        return $rules;
    }

    /**
     * @return Rule|null
     */
    private static function parseRule(string $line): ?array
    {
        [$pattern, $environment] = array_map('trim', explode('=', $line, 2)) + [1 => ''];
        if (trim($pattern, '*') === '' || !self::isName($environment) || mb_strlen($pattern) > self::MAX_LENGTH) {
            return null;
        }

        return ['pattern' => $pattern, 'environment' => $environment];
    }

    /**
     * Première ligne mal écrite, pour la nommer dans le message d'erreur ; vide si toutes conviennent.
     */
    public static function refusedLine(string $text): string
    {
        foreach (self::lines($text) as $line) {
            if (self::parseRule($line) === null) {
                return mb_substr($line, 0, self::MAX_LENGTH);
            }
        }

        return '';
    }

    /**
     * Noms d'étiquettes Docker, un par ligne ; les noms mal écrits sont ignorés.
     *
     * @return list<string>
     */
    public static function parseLabels(string $text): array
    {
        $labels = array_filter(
            self::lines($text),
            static fn (string $line): bool => preg_match('~^[a-z0-9][a-z0-9._/-]{0,99}$~iD', $line) === 1
        );

        return array_slice(array_values(array_unique($labels)), 0, self::MAX_LINES);
    }

    /**
     * Valeur de la première étiquette d'environnement présente, vide sinon. Aucune autre étiquette
     * n'est gardée.
     *
     * @param list<string> $names Étiquettes cherchées, par ordre de préférence.
     * @param array<mixed> ...$sources Étiquettes du service, puis de ses conteneurs.
     */
    public static function fromLabels(array $names, array ...$sources): string
    {
        foreach ($names as $name) {
            foreach ($sources as $labels) {
                $value = $labels[$name] ?? null;
                if (is_string($value) && self::isName(trim($value))) {
                    return trim($value);
                }
            }
        }

        return '';
    }

    /**
     * @param list<Rule> $rules
     * @param array{label: string, stack: string, endpoint: string, connection: string, appliance: string} $service
     * @return Resolved `tokens` : écritures de l'environnement à retirer du nom de la stack ; `base` :
     *     nom de l'application donné par le « * » de la règle, null sinon.
     */
    public static function resolve(array $rules, array $service): array
    {
        if ($service['label'] !== '') {
            $name = self::match($rules, $service['label'])['environment'] ?? $service['label'];

            return [
                'name'   => $name,
                'source' => self::SOURCE_LABEL,
                'tokens' => [$service['label'], $name],
                'base'   => null,
            ];
        }
        foreach ($rules as $rule) {
            foreach (['stack', 'endpoint', 'connection'] as $field) {
                $matched = self::match([$rule], $service[$field]);
                if ($matched !== null) {
                    return [
                        'name'   => $matched['environment'],
                        'source' => self::SOURCE_RULE,
                        'tokens' => [$matched['environment']],
                        'base'   => $field === 'stack' && $matched['rest'] !== '' ? $matched['rest'] : null,
                    ];
                }
            }
        }

        return [
            'name'   => $service['appliance'],
            'source' => $service['appliance'] !== '' ? self::SOURCE_APPLIANCE : self::SOURCE_NONE,
            'tokens' => [$service['appliance']],
            'base'   => null,
        ];
    }

    /**
     * Nom de l'application sans son environnement (« boutique-recette » => « boutique »).
     *
     * @param Resolved $resolved
     */
    public static function baseName(string $stack, array $resolved): string
    {
        if ($resolved['base'] !== null) {
            return mb_strtolower($resolved['base']);
        }
        $base = mb_strtolower($stack);
        foreach ($resolved['tokens'] as $token) {
            $quoted = preg_quote(mb_strtolower($token), '~');
            $stripped = $token === '' ? $base
                : (string) preg_replace('~^' . $quoted . '[-_.]+|[-_.]+' . $quoted . '$~uD', '', $base);
            $base = $stripped !== '' ? $stripped : $base;
        }

        return $base;
    }

    /**
     * Première règle dont le motif couvre toute la valeur ; `rest` : texte remplacé par « * ».
     *
     * @param list<Rule> $rules
     * @return array{environment: string, rest: string}|null
     */
    private static function match(array $rules, string $value): ?array
    {
        foreach ($rules as $rule) {
            $regex = '~^' . str_replace('\*', '(.*)', preg_quote($rule['pattern'], '~')) . '$~iuDs';
            if ($value !== '' && preg_match($regex, $value, $parts) === 1) {
                return [
                    'environment' => $rule['environment'],
                    'rest'        => trim(implode('', array_slice($parts, 1)), '-_. '),
                ];
            }
        }

        return null;
    }

    private static function isName(string $value): bool
    {
        return preg_match('/^[\p{L}\p{N}][\p{L}\p{N} ._()\/-]{0,63}$/uD', $value) === 1;
    }

    /**
     * @return list<string>
     */
    private static function lines(string $text): array
    {
        $lines = array_map('trim', preg_split('/\R/', $text) ?: []);

        return array_values(array_filter($lines, static fn (string $line): bool => $line !== ''));
    }
}

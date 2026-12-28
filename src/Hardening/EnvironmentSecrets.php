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

namespace GlpiPlugin\Dockerinventory\Hardening;

/**
 * Secrets en clair dans les variables d'environnement (#200), fonctions pures, appelées seulement
 * quand l'option de la connexion est activée.
 *
 * Règle absolue : la valeur d'une variable est examinée en mémoire et n'en sort jamais. Ce qui est
 * rendu se limite au nom de la variable et à une raison (code fixe) : ni la valeur, ni une partie,
 * ni sa longueur, ni une empreinte. Les paramètres qui la portent sont marqués SensitiveParameter
 * (masqués des traces d'appel de PHP) et aucune exception n'est levée ici.
 *
 * Champs lus, d'après la documentation officielle :
 * - Docker Engine API, ContainerInspect : Config.Env[], « NOM=valeur » ; ServiceSpec :
 *   Spec.TaskTemplate.ContainerSpec.Env[], même forme
 *   (https://docs.docker.com/reference/api/engine/version/v1.47/) ;
 * - Kubernetes, EnvVar : name, value ; valueFrom (secretKeyRef, configMapKeyRef, fieldRef...) est une
 *   référence, jamais suivie
 *   (https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/).
 *
 * @phpstan-type Variable array{name: string, reason: string}
 */
final class EnvironmentSecrets
{
    /** Nom évocateur (mot de passe, jeton, clé d'API...) avec une valeur écrite en clair. */
    public const REASON_NAME = 'name';

    /** Valeur de la forme connue d'une clé ou d'un jeton. */
    public const REASON_KEY = 'key_format';

    /** Mot de passe dans une adresse ou une chaîne de connexion. */
    public const REASON_CONNECTION = 'connection';

    public const REASONS = [self::REASON_KEY, self::REASON_CONNECTION, self::REASON_NAME];

    /** Variables gardées par service, et longueur d'un nom. */
    public const MAX_VARIABLES = 50;
    public const NAME_MAX = 100;

    /** Nom affiché quand le nom lui-même a la forme d'une clé (nom et valeur inversés). */
    public const HIDDEN_NAME = '?';

    /** Début de la valeur comparé aux formes connues. */
    private const EXAMINED_BYTES = 16384;

    /** Formes publiées de clés et de jetons. */
    private const KEY_FORMATS = [
        '/-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/',
        // AWS (identifiant de clé), GitHub, GitLab, Slack, Google, Stripe, jeton JWT signé.
        '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
        '/\bgh[pousr]_[A-Za-z0-9]{36}/',
        '/\bgithub_pat_[A-Za-z0-9_]{22}/',
        '/\bglpat-[A-Za-z0-9_-]{20}/',
        '/\bxox[abeoprs]-[A-Za-z0-9-]{10}/',
        '#hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+#',
        '/\bAIza[0-9A-Za-z_-]{35}/',
        '/\b[rs]k_live_[0-9A-Za-z]{16}/',
        '/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10}/',
    ];

    /** Mot de passe d'une chaîne de connexion, d'une adresse JDBC ou d'une option Java. */
    private const CONNECTION_FIELD
        = '/(?:^|[;&?\s.])(?:password|passwd|pwd|accountkey|sharedaccesskey)\s*=\s*([^;&\s]+)/i';

    /** Mots d'un nom qui désignent un secret. */
    private const SECRET_WORDS = [
        'PASSWORD', 'PASSWD', 'PASS', 'PWD', 'PASSPHRASE', 'PASSCODE', 'SECRET', 'SECRETS', 'TOKEN', 'APIKEY',
        'CREDENTIAL', 'CREDENTIALS', 'MDP', 'MOTDEPASSE',
    ];

    /** Fins de mot sans séparateur (PGPASSWORD, CLIENTSECRET). */
    private const SECRET_ENDINGS = '/(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|APIKEY|SECRETKEY|PRIVATEKEY)$/';

    /** Mots qui, placés juste avant KEY, désignent un secret (KEY seul est trop vague). */
    private const KEY_QUALIFIERS = [
        'API', 'SECRET', 'PRIVATE', 'ACCESS', 'ENCRYPTION', 'MASTER', 'SIGNING', 'AUTH', 'APP', 'ACCOUNT', 'STORAGE',
        'JWT',
    ];

    /** Dernier mot d'un nom qui parle du secret sans le contenir (TOKEN_TTL, SECRET_NAME). */
    private const DESCRIPTIVE_ENDINGS = [
        'TTL', 'EXPIRY', 'EXPIRE', 'EXPIRES', 'EXPIRATION', 'LIFETIME', 'TIMEOUT', 'DURATION', 'AGE', 'INTERVAL',
        'ROTATION', 'LENGTH', 'LEN', 'SIZE', 'COUNT', 'LIMIT', 'POLICY', 'REGEX', 'PATTERN', 'FORMAT', 'TYPE', 'NAME',
        'ID', 'URL', 'URI', 'ENDPOINT', 'HOST', 'PORT', 'PATH', 'DIR', 'DIRECTORY', 'FILE', 'FILENAME', 'HEADER',
        'FIELD', 'ALGORITHM', 'ALGO', 'ALG', 'ENABLED', 'DISABLED', 'REQUIRED', 'ALLOWED', 'VERSION', 'ISSUER',
        'AUDIENCE', 'PREFIX', 'SUFFIX', 'ROUNDS', 'COST', 'STORE', 'PROVIDER', 'BACKEND', 'METHOD', 'MODE', 'SECONDS',
        'MINUTES', 'HOURS', 'DAYS', 'RETRIES', 'ATTEMPTS', 'REALM', 'SCOPE', 'SCOPES', 'USER', 'USERNAME', 'EMAIL',
        'STRENGTH', 'COMPLEXITY', 'LABEL', 'REF', 'REFERENCE',
    ];

    /** Mots qui, n'importe où dans le nom, en font un réglage (PASSWORD_MIN_LENGTH, MAX_TOKEN). */
    private const DESCRIPTIVE_WORDS = [
        'MIN', 'MAX', 'PUBLIC', 'ENABLE', 'DISABLE', 'ALLOW', 'REQUIRE', 'POLICY', 'EXPIRE', 'EXPIRES',
    ];

    /** Répertoire de travail du processus, pas un mot de passe. */
    private const IGNORED_NAMES = ['PWD', 'OLDPWD'];

    /** Valeurs qui ne sont pas un secret : booléens, vides écrits en toutes lettres. */
    private const NEUTRAL_VALUES = [
        '', 'true', 'false', 'yes', 'no', 'on', 'off', 'enabled', 'disabled', '0', '1', 'null', 'nil', 'none',
    ];

    /**
     * Variables suspectes d'une liste Docker (« NOM=valeur »). Une entrée sans « = » n'a pas de
     * valeur : elle est ignorée, sans que son texte soit gardé.
     *
     * @param array<mixed> $env
     * @return list<Variable>
     */
    public static function fromDocker(#[\SensitiveParameter] array $env): array
    {
        $variables = [];
        foreach ($env as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            $separator = strpos($entry, '=');
            if ($separator === false) {
                continue;
            }
            $name = substr($entry, 0, $separator);
            $reason = self::reason($name, substr($entry, $separator + 1));
            if ($reason !== '') {
                $variables[] = ['name' => $name, 'reason' => $reason];
            }
        }

        return self::normalize($variables);
    }

    /**
     * Variables suspectes d'un conteneur Kubernetes (env[].{name, value}). Une variable avec
     * valueFrom (secretKeyRef, configMapKeyRef...) est une référence : bonne pratique, sans alerte.
     *
     * @param array<mixed> $env
     * @return list<Variable>
     */
    public static function fromKubernetes(#[\SensitiveParameter] array $env): array
    {
        $variables = [];
        foreach ($env as $entry) {
            if (!is_array($entry) || isset($entry['valueFrom'])) {
                continue;
            }
            $name = $entry['name'] ?? null;
            $value = $entry['value'] ?? null;
            if (!is_string($name) || !is_scalar($value)) {
                continue;
            }
            $reason = self::reason($name, is_bool($value) ? '' : (string) $value);
            if ($reason !== '') {
                $variables[] = ['name' => $name, 'reason' => $reason];
            }
        }

        return self::normalize($variables);
    }

    /**
     * Raison de signaler une variable, '' s'il n'y en a pas. Seul ce code sort de l'examen.
     */
    public static function reason(string $name, #[\SensitiveParameter] string $value): string
    {
        $value = trim(substr($value, 0, self::EXAMINED_BYTES));
        // Valeur écrite entre guillemets dans un fichier Compose.
        $value = trim($value, "\"'");
        if (in_array(strtolower($value), self::NEUTRAL_VALUES, true) || self::isReference($value)) {
            return '';
        }
        if (self::hasKeyFormat($value)) {
            return self::REASON_KEY;
        }
        if (self::hasConnectionPassword($value)) {
            return self::REASON_CONNECTION;
        }

        return self::isSecretName($name) && !self::isLocation($value) ? self::REASON_NAME : '';
    }

    /**
     * Le nom annonce-t-il un secret ? « DB_PASSWORD », « spring.datasource.password », « apiKey »,
     * mais ni « TOKEN_TTL », ni « PASSWORD_MIN_LENGTH », ni « DB_PASSWORD_FILE » (secret monté).
     */
    public static function isSecretName(string $name): bool
    {
        if (in_array(strtoupper(trim($name)), self::IGNORED_NAMES, true)) {
            return false;
        }
        $spaced = (string) preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', '_', substr($name, 0, 512));
        $words = preg_split('/[^A-Z]+/', strtoupper($spaced), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if (
            $words === []
            || in_array(end($words), self::DESCRIPTIVE_ENDINGS, true)
            || array_intersect($words, self::DESCRIPTIVE_WORDS) !== []
        ) {
            return false;
        }
        foreach ($words as $i => $word) {
            if (
                in_array($word, self::SECRET_WORDS, true)
                || preg_match(self::SECRET_ENDINGS, $word) === 1
                || ($word === 'KEY' && in_array($words[$i - 1] ?? '', self::KEY_QUALIFIERS, true))
            ) {
                return true;
            }
        }

        return str_contains(implode('_', $words), 'MOT_DE_PASSE');
    }

    /**
     * Liste enregistrée ou lue dans la base : noms nettoyés et uniques, raisons connues seulement.
     *
     * @param array<mixed> $variables
     * @return list<Variable>
     */
    public static function normalize(array $variables): array
    {
        $byName = [];
        foreach ($variables as $variable) {
            $name = is_array($variable) ? ($variable['name'] ?? null) : null;
            $reason = is_array($variable) ? ($variable['reason'] ?? null) : null;
            if (!is_string($name) || !in_array($reason, self::REASONS, true)) {
                continue;
            }
            $name = self::cleanName($name);
            $byName[$name] ??= ['name' => $name, 'reason' => $reason];
        }
        ksort($byName, SORT_STRING);

        return array_slice(array_values($byName), 0, self::MAX_VARIABLES);
    }

    /**
     * Nom gardé : source non fiable, seuls les caractères usuels d'un nom de variable restent, les
     * autres deviennent « ? ». Un nom qui a lui-même la forme d'une clé n'est pas gardé.
     */
    private static function cleanName(string $name): string
    {
        $name = trim($name);
        if ($name === '' || self::hasKeyFormat($name) || self::hasConnectionPassword($name)) {
            return self::HIDDEN_NAME;
        }

        return substr((string) preg_replace('/[^A-Za-z0-9_.\-]/', '?', $name), 0, self::NAME_MAX);
    }

    /**
     * Référence résolue ailleurs : ${VAR}, $VAR, $(VAR) de Kubernetes, gabarit {{ ... }}, coffre
     * (vault:, op://, AWS Secrets Manager ou SSM), valeur déjà masquée par des astérisques. Une
     * valeur par défaut écrite dans la référence (${VAR:-valeur}) reste une valeur en clair.
     */
    private static function isReference(#[\SensitiveParameter] string $value): bool
    {
        return preg_match('/^(?:\$\{\w+\}|\$[A-Za-z_]\w*|\$\([\w.\-]+\)|\{\{[^{}]*\}\}|\*+)$/', $value) === 1
            || preg_match('#^(?:vault:|op://|arn:aws[a-z-]*:(?:secretsmanager|ssm):)#', $value) === 1;
    }

    /**
     * Emplacement plutôt que secret : fichier d'un répertoire usuel, adresse web sans identifiants.
     */
    private static function isLocation(#[\SensitiveParameter] string $value): bool
    {
        $directories = 'run|var|etc|mnt|vault|secrets?|opt|home|usr|tmp|data|config|app|certs?';

        return preg_match('#^/(?:' . $directories . ')/[\w./@\-]+$#', $value) === 1
            || preg_match('#^https?://[^\s@]+$#i', $value) === 1;
    }

    private static function hasKeyFormat(#[\SensitiveParameter] string $value): bool
    {
        foreach (self::KEY_FORMATS as $format) {
            if (preg_match($format, $value) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Adresse avec compte et mot de passe avant l’arobase, ou « Server=...;Password=... », sauf si le mot de passe
     * est lui-même une référence.
     */
    private static function hasConnectionPassword(#[\SensitiveParameter] string $value): bool
    {
        $found = [];
        if (
            preg_match('#^[a-z][a-z0-9+.\-]*://[^\s:/@?\#]*:([^\s/]+)@#i', $value, $found) !== 1
            && preg_match(self::CONNECTION_FIELD, $value, $found) !== 1
        ) {
            return false;
        }

        return !self::isReference($found[1]);
    }
}

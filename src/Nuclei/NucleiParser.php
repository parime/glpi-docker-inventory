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

namespace GlpiPlugin\Dockerinventory\Nuclei;

use GlpiPlugin\Dockerinventory\Scan\ReportDecodeTrait;
use GlpiPlugin\Dockerinventory\Scan\ReportValuesTrait;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;

/**
 * Lecture du fichier JSONL de Nuclei (`nuclei -jsonl -o resultats.jsonl`), un résultat par ligne
 * (#74). Fonctions pures, sans GLPI.
 *
 * Format : structure ResultEvent du code officiel (Nuclei v3.11.1),
 * https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/output/output.go, champs `info` dans
 * https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/model/model.go, gravités dans
 * https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/model/types/severity/severity.go.
 *
 * Nuclei n'écrit que ce qu'il trouve, sauf avec l'option `-matcher-status` : une ligne
 * `matcher-status: false` dit alors qu'un modèle a été lancé sur une cible sans rien trouver, et une
 * ligne avec `error` qu'il n'a pas pu l'être (cible injoignable). Seules les premières prouvent
 * qu'un constat a disparu.
 *
 * Fichier non fiable : taille, longueur de ligne, nombre de lignes, profondeur et nombre de constats
 * bornés. Les champs qui peuvent porter un secret (`request`, `response`, `curl-command`,
 * `extracted-results`, `meta`, `interaction`, `template-encoded`) ne sont jamais lus ; les adresses
 * sont gardées sans identifiants, requête ni fragment.
 *
 * @phpstan-type Finding array{target: string, template_id: string, matcher: string, name: string,
 *     severity: string, type: string, host: string, ip: string, port: int, scheme: string, path: string,
 *     cves: list<string>, description: string, remediation: string, template_url: string,
 *     first: string, last: string}
 * @phpstan-type Report array{findings: array<string, Finding>, tested: array<string, string>,
 *     failed: array<string, true>, lines: int, invalid: int, begin: ?string, end: ?string}
 */
final class NucleiParser
{
    use ReportDecodeTrait;
    use ReportValuesTrait;

    public const MAX_BYTES = 20 * 1024 * 1024;
    /** Une ligne plus longue est comptée comme illisible. */
    public const MAX_LINE = 2 * 1024 * 1024;
    public const MAX_LINES = 200000;
    public const MAX_DEPTH = 32;
    /** Constats distincts : au-delà, le fichier est refusé plutôt que coupé. */
    public const MAX_FINDINGS = 5000;
    /** Description et correction. */
    private const MAX_TEXT = 2000;

    public const CRITICAL = 'critical';
    public const HIGH = 'high';
    public const MEDIUM = 'medium';
    public const LOW = 'low';
    public const INFO = 'info';
    public const UNKNOWN = 'unknown';

    /** Gravités de Nuclei, de la plus haute à la plus basse. */
    public const SEVERITIES = [
        self::CRITICAL, self::HIGH, self::MEDIUM, self::LOW, self::INFO, self::UNKNOWN,
    ];

    /**
     * @param string $now Date du jour « AAAA-MM-JJ HH:MM:SS » : une ligne datée plus tard est refusée.
     * @param bool $allowEmpty Un scan sans aucun constat écrit un fichier vide.
     * @return Report
     */
    public static function parse(string $content, string $now, bool $allowEmpty = false): array
    {
        $size = strlen($content);
        if ($size > self::MAX_BYTES) {
            throw new ScanReportException(ScanReportException::TOO_LARGE);
        }
        $report = [
            'findings' => [], 'tested' => [], 'failed' => [], 'lines' => 0, 'invalid' => 0, 'begin' => null,
            'end' => null,
        ];
        $matched = [];
        $offset = str_starts_with($content, "\xEF\xBB\xBF") ? 3 : 0;
        while ($offset < $size) {
            $end = strpos($content, "\n", $offset);
            $end = $end === false ? $size : $end;
            $length = $end - $offset;
            $line = $length > self::MAX_LINE ? null : trim(substr($content, $offset, $length));
            $offset = $end + 1;
            if ($line === '') {
                continue;
            }
            if (++$report['lines'] > self::MAX_LINES) {
                throw new ScanReportException(ScanReportException::TOO_MANY);
            }
            $event = $line === null ? null : self::event($line, $now);
            if ($event === null) {
                $report['invalid']++;
                continue;
            }
            $date = $event['finding']['last'];
            $report['begin'] = $report['begin'] === null ? $date : min($report['begin'], $date);
            $report['end'] = $report['end'] === null ? $date : max($report['end'], $date);
            $pair = self::pair($event['finding']['target'], $event['finding']['template_id']);
            if ($event['matched']) {
                $matched[$pair] = true;
                $key = self::key($event['finding']);
                $report['findings'][$key] = self::merge($report['findings'][$key] ?? null, $event['finding']);
                if (count($report['findings']) > self::MAX_FINDINGS) {
                    throw new ScanReportException(ScanReportException::TOO_MANY);
                }
            } elseif ($event['error']) {
                $report['failed'][$event['finding']['target']] = true;
            } else {
                $report['tested'][$pair] = max($report['tested'][$pair] ?? '', $date);
            }
        }
        if ($report['lines'] === 0 && !$allowEmpty) {
            throw new ScanReportException(ScanReportException::EMPTY);
        }
        if ($report['lines'] > 0 && $report['lines'] === $report['invalid']) {
            throw new ScanReportException(ScanReportException::UNKNOWN_FORMAT);
        }
        // Un modèle qui a trouvé quelque chose sur une cible ne prouve l'absence de rien d'autre.
        $report['tested'] = array_diff_key($report['tested'], $matched);

        return $report;
    }

    /**
     * Identité d'un constat d'un scan à l'autre : cible, modèle et détecteur du modèle.
     *
     * @param array{target: string, template_id: string, matcher: string} $finding
     */
    public static function key(array $finding): string
    {
        return hash('sha256', $finding['target'] . "\n" . $finding['template_id'] . "\n" . $finding['matcher']);
    }

    /**
     * Clé « cible et modèle » des modèles lancés sans rien trouver.
     */
    public static function pair(string $target, string $templateId): string
    {
        return $target . "\n" . $templateId;
    }

    /**
     * Hôte, port, schéma et chemin d'une adresse web, ou d'un « hôte:port », sans identifiants,
     * requête ni fragment ; null si ce n'est pas une adresse. Port 0 s'il est inconnu.
     *
     * @return array{scheme: string, host: string, port: int, path: string}|null
     */
    public static function address(string $value): ?array
    {
        $value = trim($value);
        $hasScheme = preg_match('#^[a-z][a-z0-9+.-]*://#i', $value) === 1;
        // Adresse IPv6 seule : sans crochets, parse_url() prendrait sa fin pour un port.
        if (!$hasScheme && filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $value = '[' . $value . ']';
        }
        $parts = parse_url($hasScheme ? $value : '//' . $value);
        if (!is_array($parts)) {
            return null;
        }
        $host = self::host((string) ($parts['host'] ?? ''));
        if ($host === '') {
            return null;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $path = self::str($parts['path'] ?? '', 255);

        return [
            'scheme' => mb_substr($scheme, 0, 16),
            'host'   => $host,
            'port'   => $parts['port'] ?? match ($scheme) {
                'https', 'wss' => 443,
                'http', 'ws'   => 80,
                default        => 0,
            },
            'path'   => $path === '/' ? '' : $path,
        ];
    }

    /**
     * Cible normalisée, comparable d'un scan à l'autre : « https://app.example.com:443/chemin ».
     *
     * @param array{scheme: string, host: string, port: int, path: string} $address
     */
    public static function target(array $address): string
    {
        $host = str_contains($address['host'], ':') ? '[' . $address['host'] . ']' : $address['host'];

        return ($address['scheme'] !== '' ? $address['scheme'] . '://' : '') . $host
            . ($address['port'] > 0 ? ':' . $address['port'] : '') . rtrim($address['path'], '/');
    }

    /**
     * Périmètre déclaré par la personne : une cible par ligne, comme le fichier de `nuclei -list`.
     *
     * @return array{targets: list<array{scheme: string, host: string, port: int, path: string}>,
     *     invalid: list<string>}
     */
    public static function scope(string $text): array
    {
        $scope = ['targets' => [], 'invalid' => []];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $address = self::address($line);
            if ($address === null) {
                $scope['invalid'][] = mb_substr(mb_scrub($line, 'UTF-8'), 0, 100);
            } else {
                $scope['targets'][] = $address;
            }
        }

        return $scope;
    }

    /**
     * La cible d'un constat est-elle dans le périmètre déclaré ? Avec un schéma, l'adresse doit être
     * la même ; sans schéma ni port, Nuclei n'essaie que les ports web habituels (80 et 443).
     *
     * @param list<array{scheme: string, host: string, port: int, path: string}> $scope
     */
    public static function inScope(string $target, array $scope): bool
    {
        $address = self::address($target);
        if ($address === null) {
            return false;
        }
        foreach ($scope as $entry) {
            if ($entry['scheme'] !== '' && $address['scheme'] !== '') {
                if (self::target($entry) === self::target($address)) {
                    return true;
                }
                continue;
            }
            $ports = $entry['port'] > 0 ? [$entry['port']] : [0, 80, 443];
            if (
                $entry['host'] === $address['host'] && in_array($address['port'], $ports, true)
                && rtrim($entry['path'], '/') === rtrim($address['path'], '/')
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Une ligne du fichier, null si elle n'est pas un résultat de Nuclei.
     *
     * @return array{matched: bool, error: bool, finding: Finding}|null
     */
    private static function event(string $line, string $now): ?array
    {
        try {
            $event = json_decode($line, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        } catch (\JsonException) {
            return null;
        }
        // Toujours écrits par Nuclei : template-id, info, type, timestamp et matcher-status.
        if (
            !is_array($event) || !is_array($event['info'] ?? null) || !is_bool($event['matcher-status'] ?? null)
        ) {
            return null;
        }
        $templateId = self::str($event['template-id'] ?? null, 255);
        $date = self::date($event['timestamp'] ?? null);
        $target = self::eventTarget($event);
        if ($templateId === '' || $date === null || $target === null) {
            return null;
        }
        if ($date > $now) {
            // Un jour de tolérance pour une horloge décalée ; au-delà, la date fausserait le suivi.
            if (strtotime($date) - (int) strtotime($now) > 86400) {
                return null;
            }
            $date = $now;
        }
        $info = $event['info'];
        $severity = strtolower(self::str($info['severity'] ?? null, 16));
        $place = self::address(self::str($event['matched-at'] ?? null, 2048)) ?? $target;
        $ip = self::str($event['ip'] ?? null, 45);

        return [
            'matched' => $event['matcher-status'],
            'error'   => self::str($event['error'] ?? null, 16) !== '',
            'finding' => [
                'target'       => mb_substr(self::target($target), 0, 600),
                'template_id'  => $templateId,
                'matcher'      => self::str($event['matcher-name'] ?? null, 255)
                    ?: self::str($event['extractor-name'] ?? null, 255),
                'name'         => self::str($info['name'] ?? null, 255) ?: $templateId,
                'severity'     => in_array($severity, self::SEVERITIES, true) ? $severity : self::UNKNOWN,
                'type'         => strtolower(self::str($event['type'] ?? null, 32)),
                'host'         => $place['host'],
                'ip'           => filter_var($ip, FILTER_VALIDATE_IP) !== false ? strtolower($ip) : '',
                'port'         => $place['port'] > 0 ? $place['port'] : $target['port'],
                'scheme'       => $place['scheme'],
                'path'         => $place['path'],
                'cves'         => self::cves(self::arr($info['classification'] ?? null)['cve-id'] ?? null),
                'description'  => self::str($info['description'] ?? null, self::MAX_TEXT),
                'remediation'  => self::str($info['remediation'] ?? null, self::MAX_TEXT),
                'template_url' => self::link($event['template-url'] ?? null),
                'first'        => $date,
                'last'         => $date,
            ],
        ];
    }

    /**
     * Cible du scan : `url`, sinon `host` (une adresse complète quand Nuclei saute une cible
     * injoignable) complété par `port` et `scheme`.
     *
     * @param array<mixed> $event
     * @return array{scheme: string, host: string, port: int, path: string}|null
     */
    private static function eventTarget(array $event): ?array
    {
        $host = self::str($event['host'] ?? null, 2048);
        $address = self::address(self::str($event['url'] ?? null, 2048))
            ?? self::address($host !== '' ? $host : self::str($event['matched-at'] ?? null, 2048));
        if ($address === null) {
            return null;
        }
        $port = self::str($event['port'] ?? null, 5);
        if ($address['port'] === 0 && ctype_digit($port) && (int) $port <= 65535) {
            $address['port'] = (int) $port;
        }
        if ($address['scheme'] === '') {
            $scheme = strtolower(self::str($event['scheme'] ?? null, 16));
            $address['scheme'] = preg_match('/^[a-z][a-z0-9+.-]*$/', $scheme) === 1 ? $scheme : '';
        }

        return $address;
    }

    /**
     * @param Finding|null $known
     * @param Finding $finding
     * @return Finding
     */
    private static function merge(?array $known, array $finding): array
    {
        if ($known === null) {
            return $finding;
        }
        $newest = $finding['last'] >= $known['last'] ? $finding : $known;
        $newest['first'] = min($known['first'], $finding['first']);

        return $newest;
    }

    /**
     * Nom d'hôte ou adresse IP en minuscules, '' s'il est invalide.
     */
    private static function host(string $host): string
    {
        $host = strtolower(rtrim(trim($host, '[]'), '.'));
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return $host;
        }

        return strlen($host) <= 253 && preg_match('/^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$/', $host) === 1 ? $host : '';
    }

    /**
     * Valeur seule ou liste de Nuclei (StringSlice) => identifiants CVE, dix au plus.
     *
     * @return list<string>
     */
    private static function cves(mixed $value): array
    {
        $cves = [];
        foreach (is_array($value) ? $value : explode(',', self::str($value, 1000)) as $cve) {
            $cve = strtoupper(self::str($cve, 32));
            if (preg_match('/^CVE-\d{4}-\d{4,}$/', $cve) === 1) {
                $cves[$cve] = $cve;
            }
        }

        return array_slice(array_values($cves), 0, 10);
    }

    /**
     * Lien http ou https sans identifiants, '' sinon.
     */
    private static function link(mixed $value): string
    {
        $url = self::str($value, 512);
        $parts = parse_url($url);
        if (
            !is_array($parts) || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            || isset($parts['user']) || isset($parts['pass'])
            || filter_var($url, FILTER_VALIDATE_URL) === false
        ) {
            return '';
        }

        return $url;
    }
}

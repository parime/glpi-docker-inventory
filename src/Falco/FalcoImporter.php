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

namespace GlpiPlugin\Dockerinventory\Falco;

use DbUtils;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ReadFailure;
use GlpiPlugin\Dockerinventory\RuntimeAlert;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Lecture des alertes d'une connexion Falco (#202) : nouvelles alertes comptées, regroupées, rattachées
 * aux services de l'entité de la connexion et de ses sous-entités ; alertes trop anciennes supprimées.
 *
 * Une lecture reprend OVERLAP secondes avant la précédente, pour les alertes arrivées en retard ; les
 * identifiants déjà comptés sont gardés sur la connexion (falco_cursor). Une lecture en échec ne change
 * ni les compteurs ni ce point de reprise, mais la durée de conservation s'applique quand même.
 *
 * @phpstan-import-type Alert from FalcoMapper
 * @phpstan-import-type LinkService from FalcoLinker
 */
final class FalcoImporter
{
    /** Pages lues au plus ; au-delà, les alertes les plus anciennes sont laissées et la lecture est partielle. */
    public const MAX_PAGES = 20;

    /** Alertes regroupées gardées au plus par connexion. */
    public const MAX_ALERTS = 5000;

    public const DEFAULT_RETENTION = 30;
    public const MAX_RETENTION = 365;

    /** Reprise avant la dernière lecture, en secondes. */
    private const OVERLAP = 600;

    /** Colonnes d'une alerte recopiées telles quelles. */
    private const COLUMNS = [
        'rule', 'priority', 'source', 'hostname', 'container_uid', 'container_name', 'image', 'namespace', 'pod',
        'process', 'user_name', 'tags',
    ];

    /** @var \Closure(Connection): FalcoClient */
    private \Closure $clientFactory;

    /**
     * @param (\Closure(Connection): FalcoClient)|null $clientFactory
     * @param int $maxAlerts Alertes regroupées au plus (tests).
     */
    public function __construct(?\Closure $clientFactory = null, private readonly int $maxAlerts = self::MAX_ALERTS)
    {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): FalcoClient
            => $connection->getFalcoClient();
    }

    /**
     * @return array<string, mixed> Compte rendu enregistré sur la connexion.
     */
    public function import(Connection $connection): array
    {
        global $DB;

        $id = (int) $connection->getID();
        $lock = 'plugin_dockerinventory_falco_' . $id;
        if (!$DB->getLock($lock)) {
            // Tâche automatique et lecture sur clic en même temps : les alertes seraient comptées deux fois.
            return self::emptyReport(Connection::STATUS_ERROR, FalcoException::BUSY);
        }
        try {
            $connection->getFromDB($id);

            return $this->read($connection);
        } finally {
            $DB->releaseLock($lock);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function read(Connection $connection): array
    {
        global $DB;

        $id = (int) $connection->getID();
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        $time = (int) strtotime($now);
        $retention = self::retention((int) ($connection->fields['falco_retention'] ?? 0));
        $oldest = $time - $retention * DAY_TIMESTAMP;
        $report = self::emptyReport(Connection::STATUS_OK);
        $values = [];
        try {
            $batch = $this->fetch($connection, $time, $retention, $report);
            $report['new'] = $batch['new'];
            $report['unreadable'] = $batch['unreadable'];
            $alerts = array_filter($batch['alerts'], static fn (array $alert): bool => $alert['last'] >= $oldest);
            $values['falco_cursor'] = self::cursor($time, $batch['times']);
        } catch (FalcoException $e) {
            $report = self::emptyReport(Connection::STATUS_ERROR, $e->getMessage());
            $alerts = [];
        }

        // Compteurs et point de reprise ensemble : une coupure ne doit rien faire compter deux fois.
        $DB->beginTransaction();
        try {
            $DB->delete(RuntimeAlert::getTable(), [
                'plugin_dockerinventory_connections_id' => $id,
                'last_date'                             => ['<', date('Y-m-d H:i:s', $oldest)],
            ]);
            $report['purged'] = $DB->affectedRows();
            $report['ignored'] = $this->store($id, $alerts, $now);
            if ($report['truncated'] || $report['ignored'] > 0) {
                $report['status'] = Connection::STATUS_PARTIAL;
            }
            $report = self::link($connection) + $report;
            ReadFailure::save($id, $values + [
                'last_import_date'   => $now,
                'last_import_status' => $report['status'],
                'last_import_report' => (string) json_encode($report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ] + Connection::successValues((int) $report['status'], $now));
            $DB->commit();
        } catch (\Throwable $e) {
            $DB->rollBack();
            throw $e;
        }
        $connection->getFromDB($id);
        RuntimeAlert::resetCache();

        return $report;
    }

    /**
     * @return array<string, mixed>
     */
    private static function emptyReport(int $status, string $error = ''): array
    {
        return [
            'status'     => $status,
            'version'    => '',
            'new'        => 0,
            'unreadable' => 0,
            'ignored'    => 0,
            'purged'     => 0,
            'truncated'  => false,
            'errors'     => $error === '' ? [] : [['endpoint' => '', 'code' => $error]],
        ];
    }

    /**
     * Alertes arrivées depuis la dernière lecture (ou sur la durée de conservation la première fois).
     *
     * @param array<string, mixed> $report Version et lecture interrompue, complétées ici.
     * @return array{alerts: array<string, Alert>, new: int, unreadable: int, times: array<string, int>}
     * @throws FalcoException
     */
    private function fetch(Connection $connection, int $now, int $retention, array &$report): array
    {
        $cursor = json_decode((string) ($connection->fields['falco_cursor'] ?? ''), true);
        $last = is_array($cursor) && is_int($cursor['last'] ?? null) ? $cursor['last'] : 0;
        $seen = array_fill_keys(
            array_filter(is_array($cursor['seen'] ?? null) ? $cursor['seen'] : [], is_string(...)),
            true
        );
        $since = min($retention * DAY_TIMESTAMP, max(0, $now - $last) + self::OVERLAP);
        $lowest = self::priority($connection->fields['falco_priority'] ?? null);
        $client = ($this->clientFactory)($connection);
        $report['version'] = $client->version();
        $events = [];
        $page = 1;
        do {
            $result = $client->events($since, FalcoMapper::names($lowest), $page);
            array_push($events, ...$result['events']);
            $more = $result['events'] !== [] && $page * FalcoClient::PER_PAGE < $result['total'];
        } while ($more && $page++ < self::MAX_PAGES);
        $report['truncated'] = $more;

        return FalcoMapper::group($events, $seen, $lowest, $now);
    }

    /**
     * Point de reprise : heure de cette lecture et identifiants que la prochaine peut revoir. L'heure de
     * l'alerte la plus récente sert de repère si l'horloge de GLPI avance sur celle de Falco.
     *
     * @param array<string, int> $times
     */
    private static function cursor(int $now, array $times): string
    {
        $from = min($now, $times === [] ? $now : max($times)) - 2 * self::OVERLAP;
        $seen = array_keys(array_filter($times, static fn (int $time): bool => $time >= $from));

        return (string) json_encode(['last' => $now, 'seen' => array_map(strval(...), $seen)]);
    }

    /**
     * @param array<string, Alert> $alerts
     * @return int Alertes non gardées, faute de place.
     */
    private function store(int $connectionId, array $alerts, string $now): int
    {
        global $DB;

        $known = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'alert_key', 'occurrences', 'first_date', 'last_date'],
                'FROM'   => RuntimeAlert::getTable(),
                'WHERE'  => ['plugin_dockerinventory_connections_id' => $connectionId],
            ]) as $row
        ) {
            $known[(string) $row['alert_key']] = $row;
        }
        // Les plus graves puis les plus récentes d'abord, si tout ne tient pas.
        uasort($alerts, static fn (array $a, array $b): int
            => [$a['priority'], $b['last']] <=> [$b['priority'], $a['last']]);
        $ignored = 0;
        foreach ($alerts as $key => $alert) {
            $row = $known[$key] ?? null;
            if ($row === null && count($known) >= $this->maxAlerts) {
                $ignored += $alert['occurrences'];
                continue;
            }
            $values = ['occurrences' => $alert['occurrences'] + (int) ($row['occurrences'] ?? 0), 'date_mod' => $now];
            if ($row === null || $alert['last'] >= (int) strtotime((string) $row['last_date'])) {
                $values += ['last_date' => date('Y-m-d H:i:s', $alert['last'])]
                    + array_intersect_key($alert, array_flip(self::COLUMNS));
            }
            if ($row === null || $alert['first'] < (int) strtotime((string) $row['first_date'])) {
                $values['first_date'] = date('Y-m-d H:i:s', $alert['first']);
            }
            if ($row === null) {
                $DB->insert(RuntimeAlert::getTable(), $values + [
                    'plugin_dockerinventory_connections_id' => $connectionId,
                    'alert_key'                             => $key,
                    'date_creation'                         => $now,
                ]);
                $known[$key] = ['id' => $DB->insertId()] + $values;
            } else {
                $DB->update(RuntimeAlert::getTable(), $values, ['id' => (int) $row['id']]);
            }
        }

        return $ignored;
    }

    /**
     * Rattache les alertes de la connexion aux services actuels. Le service d'une alerte plus ancienne,
     * dont le conteneur ou le pod n'existe plus, est gardé tant qu'il reste dans ces entités.
     *
     * @return array{alerts: int, services: int, unlinked: int}
     */
    public static function link(Connection $connection): array
    {
        global $DB;

        $entity = (int) $connection->fields['entities_id'];
        $entities = array_values((new DbUtils())->getSonsOf('glpi_entities', $entity));
        $services = [];
        $rows = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'name', 'kind', 'stack_name', 'service_uid', 'image', 'container_uids', 'container_names',
                    'entities_id', 'is_recursive', 'is_retired',
                ],
                'FROM'   => Service::getTable(),
                'WHERE'  => ['entities_id' => $entities],
            ]) as $row
        ) {
            $id = (int) $row['id'];
            $rows[$id] = ['entities_id' => (int) $row['entities_id'], 'is_recursive' => (int) $row['is_recursive']];
            if ((int) $row['is_retired'] === 0) {
                $services[$id] = [
                    'id'              => $id,
                    'name'            => (string) $row['name'],
                    'kind'            => (string) $row['kind'],
                    'stack_name'      => (string) $row['stack_name'],
                    'service_uid'     => (string) $row['service_uid'],
                    'image'           => (string) $row['image'],
                    'container_uids'  => self::split((string) $row['container_uids']),
                    'container_names' => self::split((string) $row['container_names']),
                ];
            }
        }
        $own = ['entities_id' => $entity, 'is_recursive' => (int) $connection->fields['is_recursive']];
        $origin = ['container_uid', 'container_name', 'image', 'namespace', 'pod'];
        $matches = [];
        $counts = ['alerts' => 0, 'services' => 0, 'unlinked' => 0];
        $linked = [];
        foreach (
            $DB->request([
                'SELECT' => [
                    'id', 'plugin_dockerinventory_services_id', 'link_method', 'entities_id', 'is_recursive',
                    ...$origin,
                ],
                'FROM'   => RuntimeAlert::getTable(),
                'WHERE'  => ['plugin_dockerinventory_connections_id' => (int) $connection->getID()],
            ]) as $alert
        ) {
            $from = [];
            foreach ($origin as $column) {
                $from[$column] = (string) $alert[$column];
            }
            // Même conteneur, plusieurs règles : une seule recherche.
            $match = $matches[implode("\n", $from)] ??= FalcoLinker::match($from, $services);
            $current = (int) $alert['plugin_dockerinventory_services_id'];
            if ($match['id'] === 0 && isset($rows[$current])) {
                $match = ['id' => $current, 'method' => (string) $alert['link_method']];
            }
            $values = [
                'plugin_dockerinventory_services_id' => $match['id'],
                'link_method'                        => $match['method'],
            ] + ($rows[$match['id']] ?? $own);
            if (array_diff_assoc(array_map(strval(...), $values), array_map(strval(...), $alert)) !== []) {
                $DB->update(RuntimeAlert::getTable(), $values, ['id' => (int) $alert['id']]);
            }
            $counts['alerts']++;
            $counts['unlinked'] += $match['id'] === 0 ? 1 : 0;
            $linked[$match['id']] = true;
        }
        unset($linked[0]);
        $counts['services'] = count($linked);

        return $counts;
    }

    /**
     * @return list<string>
     */
    private static function split(string $value): array
    {
        return $value === '' ? [] : explode(', ', $value);
    }

    /**
     * Durée de conservation en jours, de 1 à MAX_RETENTION.
     */
    public static function retention(int $days): int
    {
        return $days < 1 ? self::DEFAULT_RETENTION : min($days, self::MAX_RETENTION);
    }

    /**
     * Rang d'une priorité enregistrée ou choisie, « Warning » si elle est absente ou inconnue.
     */
    public static function priority(mixed $rank): int
    {
        return is_numeric($rank) && isset(FalcoMapper::PRIORITIES[(int) $rank]) ? (int) $rank : FalcoMapper::WARNING;
    }

    /**
     * « Tester la connexion » : version, identifiants et nombre d'alertes du dernier jour.
     *
     * @return array{ok: bool, message: string}
     */
    public static function test(FalcoClient $client): array
    {
        try {
            $version = $client->version();
            $total = $client->events(DAY_TIMESTAMP, FalcoMapper::names(FalcoMapper::LOWEST), 1, 1)['total'];
        } catch (FalcoException $e) {
            return ['ok' => false, 'message' => Connection::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }

        return [
            'ok'      => true,
            'message' => sprintf(
                __('Connexion réussie : Falcosidekick-UI %1$s, %2$d alerte(s) sur un jour.', 'dockerinventory'),
                $version !== '' ? $version : '?',
                $total
            ),
        ];
    }

    /**
     * Message du compte rendu d'une lecture.
     *
     * @param array<string, mixed> $report
     */
    public static function message(array $report): string
    {
        $message = sprintf(
            __(
                'Falco lu (%1$s) : %2$d nouvelle(s) alerte(s), %3$d service(s) concerné(s), %4$d sans service.',
                'dockerinventory'
            ),
            Connection::statusLabel((int) $report['status']),
            (int) ($report['new'] ?? 0),
            (int) ($report['services'] ?? 0),
            (int) ($report['unlinked'] ?? 0)
        );
        foreach (self::notes($report) as $note) {
            $message .= ' ' . $note;
        }

        return $message;
    }

    /**
     * Ce que la dernière lecture n'a pas pu prendre en compte.
     *
     * @param array<string, mixed> $report
     * @return list<string>
     */
    public static function notes(array $report): array
    {
        $notes = [];
        if ($report['truncated'] ?? false) {
            $notes[] = sprintf(
                __('Seules les %d alertes les plus récentes ont été lues.', 'dockerinventory'),
                self::MAX_PAGES * FalcoClient::PER_PAGE
            );
        }
        if ((int) ($report['ignored'] ?? 0) > 0) {
            $notes[] = sprintf(
                __('Alertes non gardées, faute de place : %d. Relevez la priorité minimale.', 'dockerinventory'),
                (int) $report['ignored']
            );
        }
        if ((int) ($report['unreadable'] ?? 0) > 0) {
            $notes[] = sprintf(__('Alertes illisibles ignorées : %d.', 'dockerinventory'), (int) $report['unreadable']);
        }

        return $notes;
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            FalcoException::UNAUTHORIZED => __('Identifiants refusés par Falcosidekick-UI (401).', 'dockerinventory'),
            FalcoException::FORBIDDEN    => __('Accès refusé par Falcosidekick-UI (403).', 'dockerinventory'),
            FalcoException::NOT_FOUND    => __(
                'API introuvable (404) : est-ce bien l’adresse de Falcosidekick-UI ?',
                'dockerinventory'
            ),
            FalcoException::SERVER_ERROR => __(
                'Falcosidekick-UI a répondu par une erreur : vérifier sa base Redis.',
                'dockerinventory'
            ),
            FalcoException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            FalcoException::UNEXPECTED   => __(
                'Réponse inattendue : est-ce bien Falcosidekick-UI ?',
                'dockerinventory'
            ),
            FalcoException::UNREACHABLE  => __(
                'Falcosidekick-UI injoignable (réseau, certificat, délai...).',
                'dockerinventory'
            ),
            FalcoException::BUSY         => __('Une lecture de cette connexion est déjà en cours.', 'dockerinventory'),
        ];
    }
}

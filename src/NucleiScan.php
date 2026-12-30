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

use GlpiPlugin\Dockerinventory\Compat\Base\NucleiScanBase;
use GlpiPlugin\Dockerinventory\Nuclei\NucleiParser;
use GlpiPlugin\Dockerinventory\Scan\ScanReportException;
use Session;

/**
 * Import d'un fichier de résultats Nuclei (#74) : un scan lancé par l'équipe, déposé par une
 * personne. Rien n'est lancé par le plugin et le fichier n'est pas gardé.
 *
 * Nuclei n'écrit que ce qu'il trouve : l'absence d'un constat ne prouve rien à elle seule. Un constat
 * n'est « plus constaté » que dans deux cas, plus récents que sa dernière observation :
 * - le fichier contient la ligne `matcher-status: false` du même modèle sur la même cible (option
 *   `-matcher-status` de Nuclei) ;
 * - la personne déclare les cibles analysées et confirme que les mêmes modèles ont été lancés.
 * Sinon il reste ouvert, « non revu dans le dernier import ».
 *
 * Droits : ceux des analyses importées (ImageScan). L'import porte sur l'entité active.
 */
class NucleiScan extends NucleiScanBase
{
    /** Droit des analyses importées. */
    public const RIGHTNAME = ImageScan::RIGHTNAME;

    /** Preuve de disparition : modèle relancé sans rien trouver, d'après le fichier. */
    public const PROOF_TESTED = 'tested';
    /** Preuve de disparition : périmètre déclaré par la personne. */
    public const PROOF_DECLARED = 'declared';

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Imports Nuclei', 'dockerinventory')
            : __('Import Nuclei', 'dockerinventory');
    }

    public static function getIcon()
    {
        return NucleiFinding::getIcon();
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    public static function canCreate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canUpdate(): bool
    {
        return ImageScan::canCreate();
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return ImageScan::canPurge();
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/nuclei.form.php';
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            ScanReportException::UNKNOWN_FORMAT => __(
                'Format non reconnu : fichier JSONL de Nuclei attendu (options -jsonl -o).',
                'dockerinventory'
            ),
            ScanReportException::EMPTY => __(
                'Le fichier est vide : pour un scan sans aucun constat, indiquez les cibles analysées et la date du scan.',
                'dockerinventory'
            ),
            ScanReportException::TOO_MANY => sprintf(
                __('Le fichier compte plus de %1$d constats ou de %2$d lignes.', 'dockerinventory'),
                NucleiParser::MAX_FINDINGS,
                NucleiParser::MAX_LINES
            ),
        ] + ImageScan::errorLabels();
    }

    /**
     * Importe un fichier dans l'entité active.
     *
     * @param string $scope Cibles analysées, une par ligne (facultatif).
     * @param bool $sameTemplates La personne confirme que les mêmes modèles et filtres ont été lancés.
     * @param string $scanDate Date du scan « AAAA-MM-JJ », utile seulement pour un fichier vide.
     * @return array{ok: bool, message: string, id: int, notes: list<string>}
     */
    public static function import(
        string $content,
        string $filename,
        string $scope = '',
        bool $sameTemplates = false,
        string $scanDate = ''
    ): array {
        global $DB;

        if (!self::canCreate()) {
            return self::refusal(__('Vous n’avez pas le droit d’importer une analyse.', 'dockerinventory'));
        }
        $now = (string) $_SESSION['glpi_currenttime'];
        $declared = NucleiParser::scope($scope);
        if ($declared['invalid'] !== []) {
            return self::refusal(sprintf(
                __('Cible analysée illisible : %s', 'dockerinventory'),
                $declared['invalid'][0]
            ));
        }
        if (($declared['targets'] !== []) !== $sameTemplates) {
            return self::refusal(__(
                'Indiquez les cibles analysées et cochez la confirmation, ou laissez les deux vides.',
                'dockerinventory'
            ));
        }
        $emptyDate = self::endOfDay($scanDate, $now);
        try {
            $report = NucleiParser::parse($content, $now, $sameTemplates && $emptyDate !== null);
        } catch (ScanReportException $e) {
            return self::refusal(self::errorLabels()[$e->reason] ?? __('Fichier refusé.', 'dockerinventory'));
        }
        $end = $report['end'] ?? (string) $emptyDate;

        $transaction = !$DB->inTransaction();
        if ($transaction) {
            $DB->beginTransaction();
        }
        try {
            $scan = new self();
            $id = (int) $scan->add([
                'name'         => mb_substr(basename(str_replace('\\', '/', $filename)), 0, 255),
                'entities_id'  => (int) Session::getActiveEntity(),
                'date_begin'   => $report['begin'] ?? $end,
                'date_end'     => $end,
                'findings'     => count($report['findings']),
                'tested'       => count($report['tested']),
                'invalid'      => $report['invalid'],
                'unreachable'  => count($report['failed']),
                'scope'        => implode("\n", array_map(NucleiParser::target(...), $declared['targets'])),
                'users_id'     => (int) Session::getLoginUserID(),
            ], [], false);
            if ($id <= 0) {
                throw new \RuntimeException('nucleiscan');
            }
            $counts = self::store($id, (int) $scan->fields['entities_id'], $report, $declared['targets'], $end);
            $scan->update(['id' => $id] + $counts, false);
            if ($transaction) {
                $DB->commit();
            }
        } catch (\RuntimeException) {
            if ($transaction) {
                $DB->rollBack();
            }

            return self::refusal(__('L’analyse n’a pas pu être enregistrée.', 'dockerinventory'));
        }

        $notes = [];
        if ($report['invalid'] > 0) {
            $notes[] = sprintf(
                __('Lignes illisibles ignorées : %1$d sur %2$d.', 'dockerinventory'),
                $report['invalid'],
                $report['lines']
            );
        }
        if ($report['failed'] !== []) {
            $notes[] = sprintf(
                __('Cibles que Nuclei n’a pas pu analyser en entier : %d.', 'dockerinventory'),
                count($report['failed'])
            );
        }

        return ['ok' => true, 'message' => sprintf(
            __('Import Nuclei : %1$d constats, dont %2$d nouveaux ; %3$d ne sont plus constatés.', 'dockerinventory'),
            count($report['findings']),
            $counts['created'],
            $counts['resolved']
        ), 'id' => $id, 'notes' => $notes];
    }

    /**
     * Enregistre les constats du fichier, puis clôt ceux dont la disparition est prouvée.
     *
     * @param array<string, mixed> $report Voir NucleiParser::parse().
     * @param list<array{scheme: string, host: string, port: int, path: string}> $scope
     * @return array{created: int, resolved: int}
     */
    private static function store(int $scanId, int $entityId, array $report, array $scope, string $end): array
    {
        global $DB;

        $known = [];
        foreach (
            $DB->request(['FROM' => NucleiFinding::getTable(), 'WHERE' => ['entities_id' => $entityId]]) as $row
        ) {
            $known[(string) $row['finding_key']] = $row;
        }
        $counts = ['created' => 0, 'resolved' => 0];
        foreach ($report['findings'] as $key => $finding) {
            $row = $known[$key] ?? null;
            $item = new NucleiFinding();
            if ($row === null) {
                $ok = $item->add(self::values($finding) + [
                    'finding_key'                               => $key,
                    'entities_id'                               => $entityId,
                    'date_first'                                => $finding['first'],
                    'plugin_dockerinventory_nucleiscans_id_first' => $scanId,
                    'plugin_dockerinventory_nucleiscans_id'     => $scanId,
                ], [], false) !== false;
                $counts['created']++;
            } else {
                $values = ['id' => (int) $row['id']];
                if ($finding['first'] < (string) $row['date_first']) {
                    $values['date_first'] = $finding['first'];
                }
                if ($finding['last'] >= (string) $row['date_last']) {
                    $values += self::values($finding) + ['plugin_dockerinventory_nucleiscans_id' => $scanId];
                }
                if ($row['date_resolved'] !== null && $finding['last'] > (string) $row['date_resolved']) {
                    // Constaté de nouveau.
                    $values += self::reopened();
                }
                $ok = count($values) === 1 || $item->update($values, false);
            }
            if (!$ok) {
                throw new \RuntimeException('nucleifinding');
            }
        }
        foreach ($known as $key => $row) {
            if ($row['date_resolved'] !== null || isset($report['findings'][$key])) {
                continue;
            }
            $target = (string) $row['target'];
            $last = (string) $row['date_last'];
            $tested = $report['tested'][NucleiParser::pair($target, (string) $row['template_id'])] ?? '';
            if ($tested > $last) {
                $proof = self::PROOF_TESTED;
                $date = $tested;
            } elseif (
                $end > $last && !isset($report['failed'][$target]) && NucleiParser::inScope($target, $scope)
            ) {
                $proof = self::PROOF_DECLARED;
                $date = $end;
            } else {
                continue;
            }
            $ok = (new NucleiFinding())->update([
                'id'            => (int) $row['id'],
                'date_resolved' => $date,
                'proof'         => $proof,
                'plugin_dockerinventory_nucleiscans_id_resolved' => $scanId,
            ], false);
            if (!$ok) {
                throw new \RuntimeException('nucleifinding');
            }
            $counts['resolved']++;
        }

        return $counts;
    }

    /**
     * @return array<string, mixed>
     */
    private static function reopened(): array
    {
        return [
            'date_resolved' => 'NULL',
            'proof'         => '',
            'plugin_dockerinventory_nucleiscans_id_resolved' => 0,
        ];
    }

    /**
     * Valeurs enregistrées d'un constat lu.
     *
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     */
    private static function values(array $finding): array
    {
        return [
            'name'          => $finding['name'],
            'target'        => $finding['target'],
            'template_id'   => $finding['template_id'],
            'template_url'  => $finding['template_url'],
            'matcher'       => $finding['matcher'],
            'severity'      => $finding['severity'],
            'template_type' => $finding['type'],
            'cves'          => implode(', ', $finding['cves']),
            'host'          => $finding['host'],
            'ip'            => $finding['ip'],
            'port'          => $finding['port'],
            'scheme'        => $finding['scheme'],
            'path'          => $finding['path'],
            'description'   => $finding['description'],
            'remediation'   => $finding['remediation'],
            'date_last'     => $finding['last'],
        ];
    }

    /**
     * Fin de la journée du scan (jamais après maintenant), null si la date est absente, invalide ou future.
     */
    private static function endOfDay(string $date, string $now): ?string
    {
        $date = trim($date);
        $day = \DateTimeImmutable::createFromFormat('!Y-m-d', $date);
        if ($day === false || $day->format('Y-m-d') !== $date || $date > substr($now, 0, 10)) {
            return null;
        }

        return min($date . ' 23:59:59', $now);
    }

    /**
     * Supprime un import visible (entités actives). Les constats qu'il est seul à montrer partent avec
     * lui ; ceux qu'il avait clos sont rouverts, puisque leur preuve disparaît.
     */
    public static function remove(int $id): bool
    {
        global $DB;

        $scan = new self();
        if ($id <= 0 || !self::canPurge() || !$scan->can($id, PURGE)) {
            return false;
        }
        $table = NucleiFinding::getTable();
        $DB->update($table, ['date_resolved' => null] + self::reopened(), [
            'plugin_dockerinventory_nucleiscans_id_resolved' => $id,
        ]);
        $DB->delete($table, [
            'plugin_dockerinventory_nucleiscans_id_first' => $id,
            'plugin_dockerinventory_nucleiscans_id'       => $id,
        ]);

        return $scan->delete(['id' => $id], true);
    }

    /**
     * Imports visibles, du scan le plus récent au plus ancien.
     *
     * @return list<array<string, mixed>>
     */
    public static function visible(): array
    {
        global $DB;

        $scans = [];
        foreach (
            $DB->request([
                'FROM'  => self::getTable(),
                'WHERE' => (new \DbUtils())->getEntitiesRestrictCriteria(self::getTable(), '', '', true),
                'ORDER' => ['date_end DESC', 'id DESC'],
            ]) as $row
        ) {
            $scans[] = $row;
        }

        return $scans;
    }

    /**
     * @return array{ok: bool, message: string, id: int, notes: list<string>}
     */
    private static function refusal(string $message): array
    {
        return ['ok' => false, 'message' => $message, 'id' => 0, 'notes' => []];
    }
}

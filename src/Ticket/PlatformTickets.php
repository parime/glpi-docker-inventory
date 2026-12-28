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

namespace GlpiPlugin\Dockerinventory\Ticket;

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Platform\PlatformInventory;

/**
 * Tickets de la plateforme (#201), après chaque mise à jour des cycles de vie : mêmes réglages que
 * les tickets de fin de support de la connexion (activation, délai en jours, catégorie, groupe,
 * modèle). Un ticket par connexion (table glpi_plugin_dockerinventory_platformtickets) : fin de
 * support dans le délai, kubelets hors de la politique de décalage, API retirées à migrer. Un
 * ticket existant n'est jamais modifié.
 *
 * @phpstan-import-type TicketReport from UpdateTickets
 * @phpstan-type PlatformConnection array{id: int, name: string, entities_id: int, days: int,
 *     itilcategories_id: int, groups_id: int, tickettemplates_id: int}
 * @phpstan-type Findings array{keys: list<string>, components: list<array<string, mixed>>,
 *     migrations: list<array<string, mixed>>}
 */
final class PlatformTickets
{
    public const TABLE = 'glpi_plugin_dockerinventory_platformtickets';

    /** Objets à migrer détaillés dans un ticket. */
    private const MAX_OBJECTS = 50;

    private string $now;

    public function __construct(private readonly LifecycleChecker $checker)
    {
        $this->now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
    }

    /**
     * @return TicketReport
     */
    public function process(): array
    {
        $report = UpdateTickets::emptyReport();
        foreach ($this->connections() as $connection) {
            $findings = $this->findings($connection);
            $tracked = $this->tracked($connection['id']);
            $open = $tracked !== null && UpdateTickets::isOpen($tracked['tickets_id']);
            $action = PlatformTicketPolicy::decide($findings['keys'], $tracked['findings'] ?? null, $open);
            if ($action === TicketPolicy::ACTION_CREATE) {
                $ticketId = $this->createTicket($connection, $findings);
                if ($ticketId > 0) {
                    $this->track($connection['id'], $ticketId, $findings['keys']);
                    $report['created']++;
                } else {
                    $report['errors']++;
                }
            } elseif ($action === TicketPolicy::ACTION_FOLLOWUP && $tracked !== null) {
                $content = TemplateRenderer::getInstance()->render(
                    '@dockerinventory/platform_ticket_content.html.twig',
                    $this->variables($connection, $findings) + ['followup' => true]
                );
                if ((new TicketCreator())->followup($tracked['tickets_id'], $content)) {
                    $this->track($connection['id'], $tracked['tickets_id'], $findings['keys']);
                    $report['followups']++;
                } else {
                    $report['errors']++;
                }
            } else {
                $report['unchanged']++;
            }
        }

        return $report;
    }

    /**
     * Constats à signaler d'une connexion.
     *
     * @param PlatformConnection $connection
     * @return Findings
     */
    private function findings(array $connection): array
    {
        $keys = [];
        $components = [];
        foreach (PlatformInventory::components($this->checker, false, $connection['id']) as $component) {
            $eol = $component['eol'];
            $status = (string) $eol['status_code'];
            $days = $eol['days'];
            $due = $status === CycleMatcher::STATUS_EOL || EolTicketPolicy::triggered([
                'status'  => $status,
                'product' => (string) $eol['product'],
                'cycle'   => (string) $eol['cycle'],
                'eol'     => (string) $eol['eol'],
                'days'    => is_int($days) ? $days : null,
            ], $connection['days']);
            if ($due) {
                $keys['eol:' . $component['component'] . ':' . $eol['product'] . ':' . $eol['cycle'] . ':'
                    . $eol['eol']] = true;
            }
            if ($component['skew'] !== null) {
                $keys['skew:' . $component['version'] . ':' . $component['server']] = true;
            }
            if ($due || $component['skew'] !== null) {
                $components[] = $component + ['eol_due' => $due];
            }
        }
        $migrations = PlatformInventory::migrations(false, $connection['id']);
        foreach ($migrations as $migration) {
            $keys['api:' . $migration['kind'] . ':' . $migration['namespace'] . '/' . $migration['name'] . ':'
                . $migration['api_version']] = true;
        }
        $list = array_map('strval', array_keys($keys));
        sort($list);

        return ['keys' => $list, 'components' => $components, 'migrations' => $migrations];
    }

    /**
     * @return list<PlatformConnection>
     */
    private function connections(): array
    {
        global $DB;

        $connections = [];
        $iterator = $DB->request([
            'FROM'  => Connection::getTable(),
            'WHERE' => ['type' => Connection::WORKLOAD_TYPES, 'is_active' => 1, 'ticket_eol_enabled' => 1],
            'ORDER' => 'id',
        ]);
        foreach ($iterator as $row) {
            $connections[] = [
                'id'                 => (int) $row['id'],
                'name'               => (string) $row['name'],
                'entities_id'        => (int) $row['entities_id'],
                'days'               => (int) $row['ticket_eol_days'],
                'itilcategories_id'  => (int) $row['ticket_itilcategories_id'],
                'groups_id'          => (int) $row['ticket_groups_id'],
                'tickettemplates_id' => (int) $row['ticket_tickettemplates_id'],
            ];
        }

        return $connections;
    }

    /**
     * @return array{tickets_id: int, findings: list<string>}|null
     */
    private function tracked(int $connectionId): ?array
    {
        global $DB;

        $row = $DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['plugin_dockerinventory_connections_id' => $connectionId],
            'LIMIT' => 1,
        ])->current();
        if (!is_array($row)) {
            return null;
        }
        $findings = json_decode((string) $row['findings'], true);

        return [
            'tickets_id' => (int) $row['tickets_id'],
            'findings'   => is_array($findings) ? array_values(array_map('strval', $findings)) : [],
        ];
    }

    /**
     * @param PlatformConnection $connection
     * @param Findings $findings
     */
    private function createTicket(array $connection, array $findings): int
    {
        $input = UpdateTickets::templateFields($connection['tickettemplates_id']);
        $input['name'] = sprintf(
            __('Plateforme à mettre à jour : %s', 'dockerinventory'),
            $connection['name']
        );
        $input['content'] = TemplateRenderer::getInstance()->render(
            '@dockerinventory/platform_ticket_content.html.twig',
            $this->variables($connection, $findings) + ['followup' => false]
        );

        return (new TicketCreator())->create(TicketCreator::input($input, $connection + ['appliances_id' => 0]));
    }

    /**
     * @param PlatformConnection $connection
     * @param Findings $findings
     * @return array<string, mixed>
     */
    private function variables(array $connection, array $findings): array
    {
        global $CFG_GLPI;

        return [
            'connection'       => $connection['name'],
            'components'       => $findings['components'],
            'migrations'       => array_slice($findings['migrations'], 0, self::MAX_OBJECTS),
            'migrations_total' => count($findings['migrations']),
            'threshold'        => $connection['days'],
            'platform_url'     => rtrim((string) ($CFG_GLPI['url_base'] ?? ''), '/')
                . '/plugins/dockerinventory/front/version.php?view=eol',
        ];
    }

    /**
     * @param list<string> $keys
     */
    private function track(int $connectionId, int $ticketId, array $keys): void
    {
        global $DB;

        $values = [
            'tickets_id' => $ticketId,
            'findings'   => (string) json_encode($keys),
            'date_mod'   => $this->now,
        ];
        $where = ['plugin_dockerinventory_connections_id' => $connectionId];
        $existing = $DB->request(['SELECT' => ['id'], 'FROM' => self::TABLE, 'WHERE' => $where])->current();
        if (is_array($existing)) {
            $DB->update(self::TABLE, $values, ['id' => (int) $existing['id']]);
        } else {
            $DB->insert(self::TABLE, $where + $values + ['date_creation' => $this->now]);
        }
    }
}

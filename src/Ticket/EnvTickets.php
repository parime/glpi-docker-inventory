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
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Tickets « secret en clair » (#200), après chaque import d'une connexion qui examine les variables
 * d'environnement. Réglages existants des tickets de vulnérabilité (activation, seuil « haute »),
 * catégorie, groupe et modèle des tickets de mise à jour ; aucun réglage de plus.
 *
 * Un ticket par service (table glpi_plugin_dockerinventory_envtickets), puis des suivis, jamais un
 * doublon ni un changement de statut (EnvTicketPolicy). Le ticket, le suivi et la table ne
 * contiennent que des noms de variables et des raisons : la valeur n'est connue nulle part.
 *
 * @phpstan-import-type TicketReport from UpdateTickets
 * @phpstan-import-type Finding from HardeningMapper
 * @phpstan-type EnvService array{id: int, name: string, stack_name: string, appliances_id: int,
 *     entities_id: int, threshold: string, hardening: string|null, itilcategories_id: int,
 *     groups_id: int, tickettemplates_id: int}
 */
final class EnvTickets
{
    public const TABLE = 'glpi_plugin_dockerinventory_envtickets';

    /**
     * @return TicketReport
     */
    public function process(int $connectionId): array
    {
        $report = UpdateTickets::emptyReport();
        $services = $this->services($connectionId);
        $exceptions = HardeningException::forServices(array_column($services, 'id'));
        $today = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        foreach ($services as $service) {
            $end = $exceptions[$service['id']][HardeningMapper::PLAINTEXT_SECRET]['date_end'] ?? '';
            $findings = HardeningMapper::decode($service['hardening']);
            $situation = EnvTicketPolicy::situation($findings, $end !== '' && $end >= substr($today, 0, 10));
            $tracked = $this->tracked($service['id']);
            $ticketId = $tracked['tickets_id'] ?? 0;
            $action = EnvTicketPolicy::decide(
                $situation,
                $tracked['names'] ?? null,
                UpdateTickets::isOpen($ticketId),
                $service['threshold']
            );
            if ($action === TicketPolicy::ACTION_NONE) {
                $report['unchanged']++;
                continue;
            }
            $content = $this->content($service, self::variables($findings ?? []), $tracked['names'] ?? [], $action);
            $done = $action === TicketPolicy::ACTION_CREATE
                ? ($ticketId = $this->createTicket($service, $content)) > 0
                : (new TicketCreator())->followup($ticketId, $content);
            if (!$done) {
                $report['errors']++;
                continue;
            }
            $this->track($service['id'], $ticketId, $situation['names'], $today);
            $report[$action === TicketPolicy::ACTION_CREATE ? 'created' : 'followups']++;
        }

        return $report;
    }

    /**
     * Services actifs de la connexion, si elle examine les variables et a les tickets activés.
     *
     * @return list<EnvService>
     */
    private function services(int $connectionId): array
    {
        global $DB;

        $connection = $DB->request([
            'FROM'  => Connection::getTable(),
            'WHERE' => [
                'id'                  => $connectionId,
                'type'                => Connection::WORKLOAD_TYPES,
                'is_active'           => 1,
                'check_env_variables' => 1,
                'ticket_vuln_enabled' => 1,
            ],
        ])->current();
        if (!is_array($connection)) {
            return [];
        }
        $services = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'name', 'stack_name', 'appliances_id', 'entities_id', 'hardening'],
                'FROM'   => Service::getTable(),
                'WHERE'  => ['plugin_dockerinventory_connections_id' => $connectionId, 'is_retired' => 0],
                'ORDER'  => 'id',
            ]) as $row
        ) {
            $services[] = [
                'id'                 => (int) $row['id'],
                'name'               => (string) $row['name'],
                'stack_name'         => (string) $row['stack_name'],
                'appliances_id'      => (int) $row['appliances_id'],
                'entities_id'        => (int) $row['entities_id'],
                'hardening'          => $row['hardening'] === null ? null : (string) $row['hardening'],
                'threshold'          => (string) $connection['ticket_vuln_severity'],
                'itilcategories_id'  => (int) $connection['ticket_itilcategories_id'],
                'groups_id'          => (int) $connection['ticket_groups_id'],
                'tickettemplates_id' => (int) $connection['ticket_tickettemplates_id'],
            ];
        }

        return $services;
    }

    /**
     * Variables signalées, avec le libellé de leur raison.
     *
     * @param list<Finding> $findings
     * @return list<array{name: string, reason: string}>
     */
    private static function variables(array $findings): array
    {
        $labels = Hardening::secretReasonLabels();
        $variables = [];
        foreach ($findings as $finding) {
            foreach ($finding['variables'] ?? [] as $variable) {
                $variables[] = ['name' => $variable['name'], 'reason' => $labels[$variable['reason']]];
            }
        }

        return $variables;
    }

    /**
     * @return array{tickets_id: int, names: list<string>}|null
     */
    private function tracked(int $serviceId): ?array
    {
        global $DB;

        $row = $DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['plugin_dockerinventory_services_id' => $serviceId],
            'LIMIT' => 1,
        ])->current();
        if (!is_array($row)) {
            return null;
        }
        $names = json_decode((string) $row['variables'], true);

        return [
            'tickets_id' => (int) $row['tickets_id'],
            'names'      => array_values(array_filter(is_array($names) ? $names : [], is_string(...))),
        ];
    }

    /**
     * @param array{name: string, stack_name: string} $service
     */
    public static function title(array $service): string
    {
        if ($service['stack_name'] === '') {
            return sprintf(
                __('Secret en clair dans les variables du service %s', 'dockerinventory'),
                $service['name']
            );
        }

        return sprintf(
            __('Secret en clair dans les variables du service %1$s de la stack %2$s', 'dockerinventory'),
            $service['name'],
            $service['stack_name']
        );
    }

    /**
     * @param EnvService $service
     */
    private function createTicket(array $service, string $content): int
    {
        $input = UpdateTickets::templateFields($service['tickettemplates_id']);
        $input['name'] = self::title($service);
        $input['content'] = $content;

        return (new TicketCreator())->create(TicketCreator::input($input, $service));
    }

    /**
     * Texte du ticket ou du suivi : noms et raisons seulement.
     *
     * @param EnvService $service
     * @param list<array{name: string, reason: string}> $variables
     * @param list<string> $previous
     */
    private function content(array $service, array $variables, array $previous, string $action): string
    {
        global $CFG_GLPI;

        $template = $action === TicketPolicy::ACTION_CREATE ? 'env_ticket_content' : 'env_ticket_followup';

        return TemplateRenderer::getInstance()->render('@dockerinventory/' . $template . '.html.twig', [
            'service'     => $service['name'],
            'stack'       => $service['stack_name'],
            'variables'   => $variables,
            'removed'     => array_values(array_diff($previous, array_column($variables, 'name'))),
            'service_url' => rtrim((string) ($CFG_GLPI['url_base'] ?? ''), '/')
                . '/plugins/dockerinventory/front/service.form.php?id=' . $service['id'],
        ]);
    }

    /**
     * @param list<string> $names
     */
    private function track(int $serviceId, int $ticketId, array $names, string $now): void
    {
        global $DB;

        $DB->updateOrInsert(self::TABLE, [
            'tickets_id' => $ticketId,
            'variables'  => (string) json_encode($names, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'date_mod'   => $now,
        ], ['plugin_dockerinventory_services_id' => $serviceId]);
    }
}

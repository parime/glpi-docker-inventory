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

use CommonGLPI;
use DbUtils;
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Dockerinventory\Compat\Base\RuntimeAlertBase;
use GlpiPlugin\Dockerinventory\Falco\FalcoImporter;
use GlpiPlugin\Dockerinventory\Falco\FalcoLinker;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\Ticket\TicketCreator;

/**
 * Alerte d'exécution (#202) : alertes de Falco de même règle, même priorité et même origine, comptées et
 * rattachées à un service (Falco\FalcoImporter). Lues dans Falcosidekick-UI, jamais reçues : le plugin
 * n'ouvre aucun point d'entrée et n'agit pas sur les conteneurs.
 *
 * Visible avec le droit de lecture des services, dans les entités actives. Le texte de l'alerte et la
 * ligne de commande ne sont pas enregistrés (secrets possibles) ; les autres champs viennent des
 * conteneurs et sont échappés à l'affichage.
 */
class RuntimeAlert extends RuntimeAlertBase
{
    /** Droit de lecture des services. */
    public const RIGHTNAME = Service::RIGHTNAME;

    /** Alertes sans service rattaché. */
    public const FILTER_UNLINKED = 'unlinked';

    /** Alertes par page. */
    public const PAGE_SIZE = 50;

    /** Alertes prises en compte dans le score de santé et les combinaisons à risque, en jours. */
    public const RECENT_DAYS = 7;

    /** Aucun ticket proposé (falco_ticket_priority). */
    public const NO_TICKET = -1;

    /** Une connexion Falco existe-t-elle dans les entités actives ? */
    private static ?bool $connected = null;

    public static function getTypeName($nb = 0)
    {
        return $nb > 1 ? __('Alertes d’exécution', 'dockerinventory') : __('Alerte d’exécution', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-urgent';
    }

    public static function resetCache(): void
    {
        self::$connected = null;
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

    /** Les alertes viennent de Falco : personne ne les saisit ni ne les modifie dans GLPI. */
    public static function canCreate(): bool
    {
        return false;
    }

    public static function canUpdate(): bool
    {
        return false;
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return false;
    }

    /**
     * @param array<string, scalar> $params
     */
    public static function getPageURL(bool $full = true, array $params = []): string
    {
        return ImageVersion::getOverviewURL($full) . '?'
            . http_build_query(['view' => Menu::TAB_RUNTIME] + array_filter($params, static fn ($v) => $v !== ''));
    }

    public static function getFormURLForActions(): string
    {
        global $CFG_GLPI;

        return (string) $CFG_GLPI['root_doc'] . '/plugins/dockerinventory/front/runtimealert.form.php';
    }

    /**
     * Priorités de Falco, de la plus grave à la moins grave (rangs de FalcoMapper::PRIORITIES).
     *
     * @return array<int, array{label: string, color: string, icon: string}>
     */
    public static function priorityInfos(): array
    {
        return [
            ['label' => __('Urgence', 'dockerinventory'), 'color' => 'danger', 'icon' => 'ti ti-flame'],
            ['label' => __('Alerte', 'dockerinventory'), 'color' => 'danger', 'icon' => 'ti ti-urgent'],
            ['label' => __('Critique', 'dockerinventory'), 'color' => 'danger', 'icon' => 'ti ti-alert-octagon'],
            ['label' => __('Erreur', 'dockerinventory'), 'color' => 'orange', 'icon' => 'ti ti-alert-triangle'],
            ['label' => __('Avertissement', 'dockerinventory'), 'color' => 'warning', 'icon' => 'ti ti-alert-circle'],
            ['label' => __('Remarque', 'dockerinventory'), 'color' => 'info', 'icon' => 'ti ti-note'],
            ['label' => __('Information', 'dockerinventory'), 'color' => 'secondary', 'icon' => 'ti ti-info-circle'],
            ['label' => __('Débogage', 'dockerinventory'), 'color' => 'secondary', 'icon' => 'ti ti-bug'],
        ];
    }

    /**
     * Choix d'une priorité, avec son nom dans Falco.
     *
     * @return array<int, string>
     */
    public static function priorityChoices(): array
    {
        $choices = [];
        foreach (self::priorityInfos() as $rank => $info) {
            $name = FalcoMapper::PRIORITIES[$rank];
            $choices[$rank] = $info['label'] === $name ? $name : $info['label'] . ' (' . $name . ')';
        }

        return $choices;
    }

    /**
     * @return array<string, string>
     */
    public static function methodLabels(): array
    {
        return [
            FalcoLinker::METHOD_CONTAINER => __('Rattachée par le conteneur', 'dockerinventory'),
            FalcoLinker::METHOD_TASK      => __('Rattachée par le nom de la tâche Swarm', 'dockerinventory'),
            FalcoLinker::METHOD_POD       => __('Rattachée par le pod et son namespace', 'dockerinventory'),
            FalcoLinker::METHOD_IMAGE     => __(
                'Rattachée par l’image seulement (seul service qui l’utilise) : à vérifier',
                'dockerinventory'
            ),
        ];
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!$item instanceof Service || $item->isNewItem() || !self::canView()) {
            return '';
        }
        $count = countElementsInTable(self::getTable(), self::serviceCriteria((int) $item->getID()));
        if ($count === 0 && !self::isConnected()) {
            return '';
        }

        return self::createTabEntry(
            self::getTypeName(2),
            ($_SESSION['glpishow_count_on_tabs'] ?? false) ? $count : 0,
            static::class,
            self::getIcon()
        );
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        // ajax/common.tabs.php sert le contenu sans passer par getTabNameForItem().
        if (!$item instanceof Service || !self::canView() || !$item->can($item->getID(), READ)) {
            return false;
        }
        TemplateRenderer::getInstance()->display('@dockerinventory/runtime_tab.html.twig', [
            'service_id' => (int) $item->getID(),
        ] + self::overview('', 1, (int) $item->getID()));

        return true;
    }

    /**
     * Une connexion Falco active est-elle visible dans les entités actives ?
     */
    private static function isConnected(): bool
    {
        return self::$connected ??= countElementsInTable(Connection::getTable(), [
            'type'      => Connection::TYPE_FALCO,
            'is_active' => 1,
        ] + (new DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true)) > 0;
    }

    /**
     * @return array<mixed>
     */
    private static function serviceCriteria(int $serviceId): array
    {
        return ($serviceId > 0 ? ['plugin_dockerinventory_services_id' => $serviceId] : [])
            + (new DbUtils())->getEntitiesRestrictCriteria(self::getTable(), '', '', true);
    }

    /**
     * Alertes des entités actives, ou d'un service, les plus graves puis les plus récentes d'abord.
     *
     * @param string $filter Rang d'une priorité, self::FILTER_UNLINKED, ou vide pour toutes.
     * @return array<string, mixed>
     */
    public static function overview(string $filter = '', int $page = 1, int $serviceId = 0): array
    {
        global $DB;

        $where = self::serviceCriteria($serviceId);
        $infos = self::priorityInfos();
        $counts = array_fill_keys(array_keys($infos), 0);
        $unlinked = 0;
        foreach (
            $DB->request([
                'SELECT'  => ['priority', 'plugin_dockerinventory_services_id AS service'],
                'COUNT'   => 'cpt',
                'FROM'    => self::getTable(),
                'WHERE'   => $where,
                'GROUPBY' => ['priority', 'plugin_dockerinventory_services_id'],
            ]) as $row
        ) {
            $counts[(int) $row['priority']] = ($counts[(int) $row['priority']] ?? 0) + (int) $row['cpt'];
            $unlinked += (int) $row['service'] === 0 ? (int) $row['cpt'] : 0;
        }
        $total = array_sum($counts);
        if ($filter === self::FILTER_UNLINKED && $serviceId === 0) {
            $where[] = ['plugin_dockerinventory_services_id' => 0];
            $shown = $unlinked;
        } elseif (ctype_digit($filter) && isset($infos[(int) $filter])) {
            $where[] = ['priority' => (int) $filter];
            $shown = $counts[(int) $filter];
        } else {
            $filter = '';
            $shown = $total;
        }
        $pages = max(1, (int) ceil($shown / self::PAGE_SIZE));
        $page = max(1, min($page, $pages));
        $rows = iterator_to_array($DB->request([
            'FROM'  => self::getTable(),
            'WHERE' => $where,
            'ORDER' => ['priority ASC', 'last_date DESC', 'id DESC'],
            'START' => ($page - 1) * self::PAGE_SIZE,
            'LIMIT' => self::PAGE_SIZE,
        ]), false);

        return [
            'alerts'         => self::present($rows),
            'counts'         => $counts,
            'total'          => $total,
            'unlinked'       => $unlinked,
            'filter'         => $filter,
            'page'           => $page,
            'pages'          => $pages,
            'priority_infos' => $infos,
            'methods'        => self::methodLabels(),
            'form_url'       => self::getFormURLForActions(),
            'page_url'       => self::getPageURL(),
            'connected'      => self::isConnected(),
        ];
    }

    /**
     * Lignes prêtes à afficher : service, ticket et proposition de ticket, lus une fois pour la page.
     *
     * @param list<array<string, mixed>> $rows
     * @return list<array<string, mixed>>
     */
    private static function present(array $rows): array
    {
        global $DB;

        $serviceIds = array_unique(array_map('intval', array_column($rows, 'plugin_dockerinventory_services_id')));
        $services = [];
        if ($serviceIds !== []) {
            $criteria = (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true);
            foreach (
                $DB->request([
                    'SELECT' => ['id', 'name', 'stack_name'],
                    'FROM'   => Service::getTable(),
                    'WHERE'  => ['id' => $serviceIds] + $criteria,
                ]) as $service
            ) {
                $services[(int) $service['id']] = [
                    'name'  => (string) $service['name'],
                    'stack' => (string) $service['stack_name'],
                    'url'   => Service::getFormURLWithID((int) $service['id']),
                ];
            }
        }
        $thresholds = self::ticketThresholds();
        $canCreate = \Ticket::canCreate();
        $alerts = [];
        foreach ($rows as $row) {
            $ticket = self::ticket((int) $row['tickets_id']);
            $row['service'] = $services[(int) $row['plugin_dockerinventory_services_id']] ?? null;
            $row['ticket'] = $ticket !== null && $ticket->can($ticket->getID(), READ) ? [
                'id'  => (int) $ticket->getID(),
                'url' => $ticket->getLinkURL(),
            ] : null;
            $row['propose_ticket'] = $canCreate && $ticket === null && self::reaches($row, $thresholds);
            $alerts[] = $row;
        }

        return $alerts;
    }

    /**
     * Priorité à partir de laquelle chaque connexion propose un ticket.
     *
     * @return array<int, int>
     */
    private static function ticketThresholds(): array
    {
        global $DB;

        $thresholds = [];
        foreach (
            $DB->request([
                'SELECT' => ['id', 'falco_ticket_priority'],
                'FROM'   => Connection::getTable(),
                'WHERE'  => ['type' => Connection::TYPE_FALCO],
            ]) as $row
        ) {
            $thresholds[(int) $row['id']] = (int) $row['falco_ticket_priority'];
        }

        return $thresholds;
    }

    /**
     * @param array<string, mixed> $row
     * @param array<int, int> $thresholds
     */
    private static function reaches(array $row, array $thresholds): bool
    {
        return (int) $row['priority']
            <= ($thresholds[(int) $row['plugin_dockerinventory_connections_id']] ?? self::NO_TICKET);
    }

    /**
     * Ticket déjà créé pour l'alerte ; null s'il n'y en a pas, ou plus.
     */
    private static function ticket(int $id): ?\Ticket
    {
        $ticket = new \Ticket();

        return $id > 0 && $ticket->getFromDB($id) && !$ticket->isDeleted() ? $ticket : null;
    }

    /**
     * Crée le ticket proposé pour une alerte, au nom de la personne connectée et avec ses droits. Un seul
     * ticket par alerte.
     *
     * @return array{ok: bool, message: string}
     */
    public static function createTicket(int $id): array
    {
        global $CFG_GLPI, $DB;

        $alert = new self();
        $alert->check($id, READ);
        if (!self::reaches($alert->fields, self::ticketThresholds())) {
            return ['ok' => false, 'message' => __('Aucun ticket n’est proposé pour cette alerte.', 'dockerinventory')];
        }
        if (self::ticket((int) $alert->fields['tickets_id']) !== null) {
            return ['ok' => false, 'message' => __('Un ticket existe déjà pour cette alerte.', 'dockerinventory')];
        }
        $service = new Service();
        $serviceId = (int) $alert->fields['plugin_dockerinventory_services_id'];
        $linked = $serviceId > 0 && $service->can($serviceId, READ);
        $info = self::priorityInfos()[(int) $alert->fields['priority']];
        $input = TicketCreator::input([
            'name'    => sprintf(
                __('Alerte d’exécution : %s', 'dockerinventory'),
                mb_substr((string) $alert->fields['rule'], 0, 200)
            ),
            'content' => TemplateRenderer::getInstance()->render('@dockerinventory/runtime_ticket_content.html.twig', [
                'alert'       => $alert->fields,
                'priority'    => $info['label'],
                'service'     => $linked ? $service->fields : null,
                'service_url' => $linked ? rtrim((string) ($CFG_GLPI['url_base'] ?? ''), '/')
                    . '/plugins/dockerinventory/front/service.form.php?id=' . $serviceId : '',
            ]),
        ], [
            'entities_id'       => (int) $alert->fields['entities_id'],
            'itilcategories_id' => 0,
            'groups_id'         => 0,
            'appliances_id'     => $linked ? (int) $service->fields['appliances_id'] : 0,
        ]);
        $input['type'] = \Ticket::INCIDENT_TYPE;
        $ticket = new \Ticket();
        $ticket->check(-1, CREATE, $input);
        $ticketId = (int) $ticket->add($input);
        if ($ticketId <= 0) {
            return ['ok' => false, 'message' => __('Le ticket n’a pas pu être créé.', 'dockerinventory')];
        }
        $DB->update(self::getTable(), ['tickets_id' => $ticketId], ['id' => $id]);

        return ['ok' => true, 'message' => sprintf(__('Ticket %d créé.', 'dockerinventory'), $ticketId)];
    }

    /**
     * Alerte récente la plus grave de chaque service (score de santé, combinaisons à risque).
     *
     * @param list<int> $serviceIds
     * @return array<int, array{priority: int, date: string}> Services sans alerte récente absents : cela ne
     *     prouve pas que Falco les surveille.
     */
    public static function recentByService(array $serviceIds): array
    {
        global $DB;

        if ($serviceIds === []) {
            return [];
        }
        $recent = [];
        foreach (
            $DB->request([
                'SELECT'  => [
                    'plugin_dockerinventory_services_id AS service', 'priority', 'MAX' => 'last_date AS last_date',
                ],
                'FROM'    => self::getTable(),
                'WHERE'   => [
                    'plugin_dockerinventory_services_id' => $serviceIds,
                    'last_date'                          => ['>=', self::recentDate()],
                ] + self::serviceCriteria(0),
                'GROUPBY' => ['plugin_dockerinventory_services_id', 'priority'],
                'ORDER'   => 'priority ASC',
            ]) as $row
        ) {
            $recent[(int) $row['service']] ??= [
                'priority' => (int) $row['priority'],
                'date'     => (string) $row['last_date'],
            ];
        }

        return $recent;
    }

    public static function recentDate(): string
    {
        $now = strtotime((string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')));

        return date('Y-m-d H:i:s', (int) $now - self::RECENT_DAYS * DAY_TIMESTAMP);
    }

    /**
     * Notes de la dernière lecture de chaque connexion Falco, avec son erreur.
     *
     * @param list<array<string, mixed>> $sources Lignes de Connection::sourceRows().
     * @return array<string, list<string>> Par nom de connexion ; celles sans remarque sont absentes.
     */
    public static function sourceNotes(array $sources): array
    {
        $notes = [];
        foreach ($sources as $source) {
            $report = is_array($source['report'] ?? null) ? $source['report'] : [];
            $lines = FalcoImporter::notes($report);
            foreach (is_array($report['errors'] ?? null) ? $report['errors'] : [] as $error) {
                $lines[] = Connection::errorLabels()[$error['code']] ?? (string) $error['code'];
            }
            if ($lines !== []) {
                $notes[(string) $source['name']] = $lines;
            }
        }

        return $notes;
    }
}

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

use CommonDBTM;
use CronTask;
use Dropdown;
use Entity;
use GlpiPlugin\Dockerinventory\Digest\DigestRules;
use GlpiPlugin\Dockerinventory\Digest\DigestSettings;
use GlpiPlugin\Dockerinventory\Digest\FactCollector;
use Notification;
use Notification_NotificationTemplate;
use NotificationEvent;

/**
 * Récapitulatif périodique (#86) : nouvelles vulnérabilités critiques ou hautes, versions majeures
 * disponibles, fins de support et services retirés, dans une notification GLPI au lieu d'un ticket
 * par service. Un récapitulatif par entité, envoyé seulement aux comptes qui peuvent y lire les
 * services (NotificationTargetDigest).
 *
 * Une ligne par entité : date du dernier passage et constats déjà annoncés (`known`, clés seulement).
 * La tâche automatique `servicedigest` passe chaque jour et ne fait rien tant que le récapitulatif
 * est désactivé (par défaut) ou que la période n'est pas écoulée. Sans nouveauté, rien n'est envoyé.
 *
 * @phpstan-import-type Line from DigestRules
 */
class Digest extends CommonDBTM
{
    public const CRON_NAME = 'servicedigest';

    /** Événement de notification (NotificationTargetDigest). */
    public const EVENT_DIGEST = 'digest';

    /** Identifiants de vulnérabilité cités au plus par service. */
    private const MAX_CVES = 5;

    public static function getTypeName($nb = 0)
    {
        return $nb > 1
            ? __('Récapitulatifs périodiques', 'dockerinventory')
            : __('Récapitulatif périodique', 'dockerinventory');
    }

    public static function getIcon()
    {
        return 'ti ti-mail-fast';
    }

    public static function canView(): bool
    {
        return Service::canView();
    }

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
     * Libellé, icône et aide de chaque rubrique.
     *
     * @return array<string, array{label: string, icon: string, help: string}>
     */
    public static function sectionInfos(): array
    {
        return [
            DigestRules::SECTION_VULNERABILITIES => [
                'label' => __('Nouvelles vulnérabilités', 'dockerinventory'),
                'icon'  => 'ti ti-bug',
                'help'  => __(
                    'Critiques et hautes, d’après l’analyse importée de l’image ou, à défaut, Harbor.',
                    'dockerinventory'
                ),
            ],
            DigestRules::SECTION_VERSIONS => [
                'label' => __('Versions majeures disponibles', 'dockerinventory'),
                'icon'  => 'ti ti-arrow-big-up-line',
                'help'  => __('Annoncées une fois par version majeure.', 'dockerinventory'),
            ],
            DigestRules::SECTION_EOL => [
                'label' => __('Fins de support', 'dockerinventory'),
                'icon'  => 'ti ti-calendar-x',
                'help'  => __(
                    'Images bientôt en fin de support, puis en fin de support (source à activer).',
                    'dockerinventory'
                ),
            ],
            DigestRules::SECTION_RETIRED => [
                'label' => __('Services retirés', 'dockerinventory'),
                'icon'  => 'ti ti-archive',
                'help'  => __('Services disparus de leur plateforme.', 'dockerinventory'),
            ],
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function periodLabels(): array
    {
        return [
            DigestRules::PERIOD_DAILY   => __('Tous les jours', 'dockerinventory'),
            DigestRules::PERIOD_WEEKLY  => __('Toutes les semaines', 'dockerinventory'),
            DigestRules::PERIOD_MONTHLY => __('Tous les mois', 'dockerinventory'),
        ];
    }

    /**
     * Ce que dit une ligne, dans la langue courante (celle du destinataire à l'envoi).
     *
     * @param Line $line
     */
    public static function detail(array $line): string
    {
        $data = $line['data'];

        return match ($line['section']) {
            DigestRules::SECTION_VULNERABILITIES => self::vulnerabilityDetail($line),
            DigestRules::SECTION_VERSIONS => sprintf(
                __('%1$s déployée, %2$s disponible', 'dockerinventory'),
                $data['from'],
                $data['to']
            ),
            DigestRules::SECTION_EOL => sprintf(
                '%1$s : %2$s %3$s%4$s',
                LifecycleProduct::statusInfo($data['status'])['label'],
                $data['product'],
                $data['cycle'],
                $data['eol'] !== '' ? ' (' . \Html::convDate($data['eol']) . ')' : ''
            ),
            default => sprintf(__('Retiré le %s', 'dockerinventory'), \Html::convDate(substr($data['date'], 0, 10))),
        };
    }

    /**
     * @param Line $line
     */
    private static function vulnerabilityDetail(array $line): string
    {
        $text = sprintf(__('%1$d critique(s), %2$d haute(s)', 'dockerinventory'), $line['critical'], $line['high']);
        if ($line['previous'] !== null) {
            return $text . ' ' . sprintf(
                __('(avant : %1$d et %2$d)', 'dockerinventory'),
                $line['previous'][0],
                $line['previous'][1]
            );
        }
        if ($line['cves'] === []) {
            return $text;
        }
        $more = count($line['cves']) - self::MAX_CVES;

        return $text . ' : ' . implode(', ', array_slice($line['cves'], 0, self::MAX_CVES))
            . ($more > 0 ? ' (+' . $more . ')' : '');
    }

    /**
     * Rubriques prêtes à afficher (message et aperçu) : lignes traduites, bornées à MAX_LINES.
     *
     * @param array<string, list<Line>> $sections
     * @return array<string, array{label: string, icon: string, count: int, more: int,
     *     rows: list<array{service: string, stack: string, image: string, detail: string, url: string}>}>
     */
    public static function present(array $sections): array
    {
        global $CFG_GLPI;

        // Adresse complète : le message est lu hors de GLPI.
        $base = rtrim((string) ($CFG_GLPI['url_base'] ?? ''), '/') . '/plugins/dockerinventory/front/';
        $infos = self::sectionInfos();
        $result = [];
        foreach ($sections as $section => $lines) {
            $rows = [];
            foreach (array_slice($lines, 0, DigestRules::MAX_LINES) as $line) {
                $rows[] = [
                    'service' => $line['service'],
                    'stack'   => $line['stack'],
                    'image'   => $line['image'],
                    'detail'  => self::detail($line),
                    'url'     => $base . ($line['services_id'] > 0
                        ? 'service.form.php?id=' . $line['services_id']
                        : 'version.php'),
                ];
            }
            $result[$section] = [
                'label' => $infos[$section]['label'],
                'icon'  => $infos[$section]['icon'],
                'count' => count($lines),
                'more'  => count($lines) - count($rows),
                'rows'  => $rows,
            ];
        }

        return $result;
    }

    /**
     * Prochain récapitulatif des entités actives, tel qu'il partirait maintenant : rien n'est écrit
     * ni envoyé. Vide sans le droit de lecture des services.
     *
     * @return list<array{entity: string, since: string, sections: array<string, array<string, mixed>>}>
     */
    public static function preview(): array
    {
        if (!self::canView()) {
            return [];
        }
        $settings = DigestSettings::get();
        $today = self::now();
        $entities = array_values(array_map('intval', $_SESSION['glpiactiveentities'] ?? []));
        $collector = new FactCollector($settings['sections'], $entities);
        $digests = [];
        foreach ($collector->entities() as $entity) {
            $state = self::state($entity, $settings['period'], $today);
            $fresh = DigestRules::fresh($collector->collect($entity, $state['since']), $state['known']);
            if ($fresh !== []) {
                $digests[] = [
                    'entity'   => (string) Dropdown::getDropdownName(Entity::getTable(), $entity),
                    'since'    => $state['last'],
                    'sections' => self::present(DigestRules::lines($fresh, $state['known'])),
                ];
            }
        }

        return $digests;
    }

    /**
     * Ce qui a déjà été annoncé pour une entité.
     *
     * @return array{id: int, last: string, since: string, known: array<string, array{d: string, n?: array{int, int}}>}
     */
    private static function state(int $entity, string $period, string $today): array
    {
        global $DB;

        $row = $DB->request([
            'FROM' => self::getTable(), 'WHERE' => ['entities_id' => $entity], 'LIMIT' => 1,
        ])->current();
        $last = (string) ($row['date_last'] ?? '');

        return [
            'id'    => (int) ($row['id'] ?? 0),
            'last'  => $last,
            // Un import daté d'avant le dernier passage a pu finir après : deux jours de recouvrement,
            // les services déjà annoncés étant reconnus à leur clé.
            'since' => $last === ''
                ? DigestRules::periodStart($period, $today)
                : date('Y-m-d H:i:s', (int) strtotime($last . ' -2 days')),
            'known' => DigestRules::decode((string) ($row['known'] ?? '')),
        ];
    }

    /**
     * Les notifications de GLPI peuvent-elles partir ? Sinon rien n'est retenu comme annoncé.
     */
    public static function canNotify(): bool
    {
        global $CFG_GLPI;

        return !empty($CFG_GLPI['use_notifications'])
            && Notification_NotificationTemplate::hasActiveMode()
            && countElementsInTable(Notification::getTable(), [
                'itemtype' => self::class, 'event' => self::EVENT_DIGEST, 'is_active' => 1,
            ]) > 0;
    }

    /**
     * Récapitulatif de chaque entité qui a du nouveau, puis mémoire mise à jour. Relancé, il ne trouve
     * plus rien de nouveau.
     *
     * @return int Nombre de récapitulatifs envoyés.
     */
    public static function send(): int
    {
        global $DB;

        $settings = DigestSettings::get();
        $now = self::now();
        $collector = new FactCollector($settings['sections']);
        $sent = 0;
        foreach ($collector->entities() as $entity) {
            $state = self::state($entity, $settings['period'], $now);
            $facts = $collector->collect($entity, $state['since']);
            $fresh = DigestRules::fresh($facts, $state['known']);
            if ($state['id'] === 0) {
                $DB->insert(self::getTable(), ['entities_id' => $entity, 'date_creation' => $now]);
                $state['id'] = (int) $DB->insertId();
            }
            $digest = new self();
            if ($fresh !== [] && $digest->getFromDB($state['id'])) {
                NotificationEvent::raiseEvent(self::EVENT_DIGEST, $digest, [
                    'sections' => DigestRules::lines($fresh, $state['known']),
                    'since'    => $state['last'],
                ]);
                $sent++;
            }
            $DB->update(self::getTable(), [
                'known'     => (string) json_encode(DigestRules::remember($state['known'], $facts, $now)),
                'date_last' => $now,
                'date_mod'  => $now,
            ], ['id' => $state['id']]);
        }

        return $sent;
    }

    /**
     * @return array{description: string}
     */
    public static function cronInfo(string $name): array
    {
        return ['description' => __(
            'Récapitulatif périodique des nouveautés des services de conteneurs, par notification',
            'dockerinventory'
        )];
    }

    /**
     * Tâche automatique quotidienne : envoie le récapitulatif quand il est activé et que la période
     * est écoulée.
     */
    public static function cronServicedigest(CronTask $task): int
    {
        $settings = DigestSettings::get();
        if (!$settings['enabled'] || !DigestRules::isDue($settings['last_run'], $settings['period'], self::now())) {
            return 0;
        }
        if (!self::canNotify()) {
            $task->log(self::notifyWarning());

            return 0;
        }
        $sent = self::send();
        DigestSettings::saveLastRun(self::now());
        $task->addVolume($sent);
        $task->log(sprintf(
            _n('%d récapitulatif envoyé', '%d récapitulatifs envoyés', $sent, 'dockerinventory'),
            $sent
        ));

        return $sent > 0 ? 1 : 0;
    }

    public static function notifyWarning(): string
    {
        return __(
            'Récapitulatif non envoyé : notifications de GLPI désactivées, ou celle du récapitulatif inactive.',
            'dockerinventory'
        );
    }

    /**
     * Écran de réglage : réglages, choix possibles, état de l'envoi et, sur demande, aperçu.
     *
     * @param array<mixed> $draft Saisie refusée à rendre (FormDraft), vide sinon.
     * @return array<string, mixed>
     */
    public static function settingsView(bool $preview, array $draft = []): array
    {
        $cron = new CronTask();
        $found = $cron->getFromDBbyName(self::class, self::CRON_NAME);

        return [
            // Seul refus : activé sans aucune rubrique.
            'settings'       => ($draft === [] ? [] : [
                'enabled'  => !empty($draft['digest_enabled']),
                'period'   => FormDraft::text($draft, 'digest_period', ''),
                'sections' => [],
            ]) + DigestSettings::get(),
            'periods'        => self::periodLabels(),
            'section_infos'  => self::sectionInfos(),
            'can_notify'     => self::canNotify(),
            'cron_active'    => $found && (int) $cron->fields['state'] !== CronTask::STATE_DISABLE,
            'cron_url'       => $found ? CronTask::getFormURLWithID((int) $cron->getID()) : '',
            'notify_url'     => (bool) Notification::canView() ? Notification::getSearchURL() : '',
            'can_preview'    => self::canView(),
            'digests'        => $preview ? self::preview() : null,
            'preview_url'    => ConfigPage::url(ConfigPage::TAB_DIGEST, ['preview' => '1']),
        ];
    }

    private static function now(): string
    {
        return (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
    }
}

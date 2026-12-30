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

use Dropdown;
use Entity;
use GlpiPlugin\Dockerinventory\Digest\DigestRules;
use GlpiPlugin\Dockerinventory\Install\DigestNotification;
use NotificationTarget;

/**
 * Récapitulatif périodique (#86) : envoyé par la tâche automatique `servicedigest` (Digest::send())
 * aux cibles choisies dans Configuration > Notifications (profils, groupes, utilisateurs). À
 * l'installation : les profils qui administrent la configuration de GLPI.
 *
 * Un destinataire ne reçoit le récapitulatif d'une entité que s'il peut y lire les services
 * (Service::isReadableBy()), quelle que soit la cible.
 *
 * @phpstan-import-type Line from DigestRules
 * @extends NotificationTarget<Digest>
 */
class NotificationTargetDigest extends NotificationTarget
{
    public function getEvents()
    {
        return [
            Digest::EVENT_DIGEST => __('Récapitulatif périodique des conteneurs', 'dockerinventory'),
        ];
    }

    /**
     * @param array<string, mixed> $infos
     */
    public function validateSendTo($event, array $infos, $notify_me = false, $emitter = null)
    {
        if (
            !$this->obj instanceof Digest
            || !Service::isReadableBy((int) ($infos['users_id'] ?? 0), (int) $this->obj->fields['entities_id'])
        ) {
            return false;
        }

        return parent::validateSendTo($event, $infos, $notify_me, $emitter);
    }

    public function addDataForTemplate($event, $options = [])
    {
        global $CFG_GLPI;

        /** @var Digest $digest */
        $digest = $this->obj;
        /** @var array<string, list<Line>> $lines */
        $lines = $options['sections'] ?? [];
        $sections = Digest::present($lines);
        $since = (string) ($options['since'] ?? '');

        $this->data['##digest.action##'] = $this->getAllEvents()[$event] ?? '';
        $this->data['##digest.entity##'] = (string) Dropdown::getDropdownName(
            Entity::getTable(),
            (int) $digest->fields['entities_id']
        );
        $this->data['##digest.since##'] = $since === ''
            ? __('Premier récapitulatif : état actuel', 'dockerinventory')
            : sprintf(__('Depuis le %s', 'dockerinventory'), (string) \Html::convDateTime($since));
        $this->data['##digest.total##'] = (string) array_sum(array_column($sections, 'count'));
        $this->data['##digest.url##'] = rtrim((string) ($CFG_GLPI['url_base'] ?? ''), '/')
            . '/plugins/dockerinventory/front/service.php';
        foreach (DigestRules::SECTIONS as $section) {
            $rows = $sections[$section]['rows'] ?? [];
            // Vide sans nouveauté : la rubrique disparaît du message (##IFdigest.x##).
            $this->data['##digest.' . $section . '##'] = $rows === [] ? '' : (string) $sections[$section]['count'];
            $more = $sections[$section]['more'] ?? 0;
            $this->data['##digest.' . $section . '.more##'] = $more > 0 ? sprintf(
                _n('et %d autre, dans GLPI', 'et %d autres, dans GLPI', $more, 'dockerinventory'),
                $more
            ) : '';
            $this->data[DigestNotification::LOOP . $section] = array_map(static function (array $row): array {
                $tags = [];
                foreach ($row as $name => $value) {
                    $tags['##line.' . $name . '##'] = $value;
                }
                $tags['##line.stack##'] = $row['stack'] === '' ? '' : ' (' . $row['stack'] . ')';

                return $tags;
            }, $rows);
        }

        $this->getTags();
        foreach ($this->tag_descriptions[NotificationTarget::TAG_LANGUAGE] as $tag => $values) {
            if (!isset($this->data[$tag])) {
                $this->data[$tag] = $values['label'];
            }
        }
    }

    public function getTags()
    {
        $tags = [
            'digest.action' => _n('Event', 'Events', 1),
            'digest.entity' => Entity::getTypeName(1),
            'digest.since'  => __('Période', 'dockerinventory'),
            'digest.total'  => __('Nombre de nouveautés', 'dockerinventory'),
            'digest.url'    => __('Voir le détail dans GLPI', 'dockerinventory'),
        ];
        foreach (Digest::sectionInfos() as $section => $infos) {
            $tags['digest.' . $section] = $infos['label'];
            $this->addTagToList([
                'tag'     => DigestNotification::LOOP . $section,
                'label'   => $infos['label'],
                'value'   => false,
                'foreach' => true,
            ]);
        }
        foreach ($tags as $tag => $label) {
            $this->addTagToList(['tag' => $tag, 'label' => $label, 'value' => true]);
        }
        $lineTags = [
            'line.service' => __('Service', 'dockerinventory'),
            'line.stack'   => __('Stack', 'dockerinventory'),
            'line.image'   => __('Image', 'dockerinventory'),
            'line.detail'  => __('Détail', 'dockerinventory'),
            'line.url'     => __('URL'),
        ];
        foreach ($lineTags as $tag => $label) {
            $this->addTagToList(['tag' => $tag, 'label' => $label, 'value' => true, 'lang' => false]);
        }

        asort($this->tag_descriptions);
    }
}

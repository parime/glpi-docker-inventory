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
use NotificationTarget;

/**
 * Premier échec de lecture d'une connexion (ReadFailure) : envoyé aux cibles choisies dans Configuration >
 * Notifications ; à l'installation, les profils qui administrent la configuration de GLPI. Quelle que soit la
 * cible, un destinataire ne reçoit le message que s'il peut ouvrir la connexion (ReadFailure::canReceive()).
 * Ni adresse ni identifiant de la plateforme dans les balises.
 *
 * @extends NotificationTarget<Connection>
 */
class NotificationTargetConnection extends NotificationTarget
{
    public function getEvents()
    {
        return [ReadFailure::EVENT => __('Lecture d’une connexion Docker en échec', 'dockerinventory')];
    }

    /**
     * @param array<string, mixed> $infos
     */
    public function validateSendTo($event, array $infos, $notify_me = false, $emitter = null)
    {
        if (
            !$this->obj instanceof Connection
            || !ReadFailure::canReceive((int) ($infos['users_id'] ?? 0), $this->obj)
        ) {
            return false;
        }

        return parent::validateSendTo($event, $infos, $notify_me, $emitter);
    }

    public function addDataForTemplate($event, $options = [])
    {
        global $CFG_GLPI;

        /** @var Connection $connection */
        $connection = $this->obj;
        $fields = $connection->fields;
        $type = (string) ($fields['type'] ?? '');
        $success = (string) ($fields['last_success_date'] ?? '');

        $this->data['##connection.action##']  = $this->getAllEvents()[$event] ?? '';
        $this->data['##connection.name##']    = (string) ($fields['name'] ?? '');
        $this->data['##connection.type##']    = Connection::typeLabels()[$type] ?? $type;
        $this->data['##connection.date##']    = (string) \Html::convDateTime($connection->failureDate());
        $this->data['##connection.reason##']  = $connection->failureReason();
        $this->data['##connection.success##'] = $success !== ''
            ? (string) \Html::convDateTime($success)
            : __('Jamais', 'dockerinventory');
        $this->data['##connection.entity##']  = (string) Dropdown::getDropdownName(
            Entity::getTable(),
            (int) ($fields['entities_id'] ?? 0)
        );
        $this->data['##connection.advice##']  = self::advice();
        $this->data['##connection.url##']     = $CFG_GLPI['url_base'] . '/plugins/dockerinventory/front/'
            . 'connection.form.php?id=' . (int) $connection->getID();

        $this->getTags();
        foreach ($this->tag_descriptions[NotificationTarget::TAG_LANGUAGE] as $tag => $values) {
            $this->data[$tag] ??= $values['label'];
        }
    }

    /**
     * Conduite à tenir, dans la langue du destinataire (calculée à l'envoi).
     */
    public static function advice(): string
    {
        return __(
            'Ouvrez la connexion, corrigez la cause, puis « Tester la connexion ». Vous ne recevrez pas d’autre '
            . 'message avant une lecture réussie.',
            'dockerinventory'
        );
    }

    public function getTags()
    {
        $tags = [
            'connection.action'  => _n('Event', 'Events', 1),
            'connection.name'    => __('Connexion', 'dockerinventory'),
            'connection.type'    => _n('Type', 'Types', 1),
            'connection.date'    => __('Date de l’échec', 'dockerinventory'),
            'connection.reason'  => __('Raison', 'dockerinventory'),
            'connection.success' => __('Dernière lecture réussie', 'dockerinventory'),
            'connection.entity'  => Entity::getTypeName(1),
            'connection.advice'  => __('Conduite à tenir', 'dockerinventory'),
            'connection.url'     => __('URL'),
        ];
        foreach ($tags as $tag => $label) {
            $this->addTagToList(['tag' => $tag, 'label' => $label, 'value' => true]);
        }

        asort($this->tag_descriptions);
    }
}

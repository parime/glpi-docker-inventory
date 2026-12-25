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

namespace GlpiPlugin\Dockerinventory\Agent;

use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;

/**
 * Conteneurs Docker inventoriés par l'agent GLPI (#184), tels que le cœur de GLPI les range :
 * l'agent (module Virtualization::Docker) envoie chaque conteneur de `docker ps -a` dans la section
 * VIRTUALMACHINES, avec `vmtype` « docker », `uuid` (identifiant court du conteneur), `name`,
 * `image` et `status` (running ou off). Le cœur l'enregistre dans `glpi_itemvirtualmachines`
 * (type de machine virtuelle « docker », état « running » ou « off ») ; l'image n'y est pas gardée.
 *
 * Fonctions pures : ligne lue dans GLPI => valeurs d'un service, d'un hôte, rapprochements.
 *
 * @phpstan-type AgentContainer array{computers_id: int, computer_name: string, name: string, uuid: string,
 *     state: string}
 */
final class AgentMapper
{
    /** Nom du type de machine virtuelle donné par l'agent aux conteneurs Docker. */
    public const VM_TYPE = 'docker';

    /** Préfixe des identifiants (services, hôtes) de cette source dans les tables du plugin. */
    public const UID_PREFIX = 'agent';

    private const UID_MAX = 255;

    /**
     * État d'un conteneur, dans les valeurs de Docker déjà utilisées pour les hôtes autonomes :
     * « running » ; « off » de l'agent => « exited » ; autre état => tel quel, en minuscules.
     */
    public static function state(string $vmState): string
    {
        $state = strtolower(trim($vmState));

        return match ($state) {
            'running', 'on'   => 'running',
            'off', 'shutdown' => 'exited',
            default           => $state,
        };
    }

    /**
     * Identifiant stable d'un conteneur : hôte et nom. Un conteneur recréé sous le même nom (nouvel
     * identifiant Docker) reste le même élément.
     */
    public static function serviceUid(int $computerId, string $name): string
    {
        $key = sprintf('%s:%d:%s', self::UID_PREFIX, $computerId, $name);
        if (strlen($key) <= self::UID_MAX) {
            return $key;
        }
        // sha1 sert seulement d'identifiant stable (aucun usage cryptographique), comme pour Portainer.
        $fingerprint = sha1($key); // NOSONAR : identifiant stable, aucun usage cryptographique

        return substr($key, 0, self::UID_MAX - 41) . ':' . $fingerprint;
    }

    public static function nodeUid(int $computerId): string
    {
        return sprintf('%s:%d', self::UID_PREFIX, $computerId);
    }

    /**
     * Valeurs d'un service (conteneur autonome) pour InventoryStore::upsertService().
     *
     * @param AgentContainer $container
     * @return array<string, mixed>
     */
    public static function service(array $container): array
    {
        $state = self::state($container['state']);

        return [
            'service_uid'      => self::serviceUid($container['computers_id'], $container['name']),
            'name'             => $container['name'],
            'stack_name'       => '',
            'kind'             => PortainerMapper::KIND_CONTAINER,
            // Le cœur de GLPI ne garde pas l'image envoyée par l'agent : ni image, ni tag, ni empreinte.
            'image'            => '',
            'tag'              => '',
            'digest'           => '',
            'mode'             => PortainerMapper::KIND_CONTAINER,
            'replicas'         => 1,
            'running_replicas' => $state === 'running' ? 1 : 0,
            'ports'            => '',
            'networks'         => '',
            'secrets'          => '',
            'volumes'          => '',
            'state'            => $state,
            'restart_policy'   => '',
            'container_uids'   => strtolower(trim($container['uuid'])),
            'container_names'  => $container['name'],
        ];
    }

    /**
     * Hôte (ordinateur GLPI inventorié par l'agent), enregistré comme un hôte Docker autonome.
     *
     * @return array{node_uid: string, hostname: string, role: string, availability: string, state: string,
     *     engine_version: string, address: string}
     */
    public static function node(int $computerId, string $computerName): array
    {
        return [
            'node_uid'       => self::nodeUid($computerId),
            'hostname'       => $computerName,
            'role'           => PortainerMapper::ROLE_STANDALONE,
            'availability'   => 'active',
            'state'          => 'ready',
            'engine_version' => '',
            'address'        => '',
        ];
    }

    /**
     * Le conteneur est-il déjà connu d'une autre source sur le même hôte ? Même identifiant Docker
     * (l'agent donne l'identifiant court, les autres sources l'identifiant complet), même nom, ou
     * tâche d'un service Swarm (« service.emplacement.tâche »).
     *
     * @param array{uids: list<string>, names: list<string>, swarm: list<string>} $known
     */
    public static function isKnown(string $uuid, string $name, array $known): bool
    {
        $uuid = strtolower(trim($uuid));
        if ($uuid !== '') {
            foreach ($known['uids'] as $uid) {
                if (str_starts_with(strtolower($uid), $uuid)) {
                    return true;
                }
            }
        }
        if (in_array($name, $known['names'], true)) {
            return true;
        }
        foreach ($known['swarm'] as $service) {
            if ($service !== '' && str_starts_with($name, $service . '.')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Valeurs d'une colonne jointe par « , » (container_uids, container_names).
     *
     * @return list<string>
     */
    public static function split(string $joined): array
    {
        return array_values(array_filter(
            array_map('trim', explode(',', $joined)),
            static fn (string $value): bool => $value !== ''
        ));
    }
}

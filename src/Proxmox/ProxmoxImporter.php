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

namespace GlpiPlugin\Dockerinventory\Proxmox;

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\Node;
use GlpiPlugin\Dockerinventory\Service;

/**
 * Import en lecture seule des conteneurs LXC de Proxmox VE (#82), dans les mêmes tables que les autres
 * sources. Les machines virtuelles et les hôtes eux-mêmes ne sont pas suivis ici.
 *
 * - nœud => rattaché à l'ordinateur du même nom, comme un nœud Swarm ou Kubernetes ;
 * - conteneur => fiche de service, repérée par son identifiant (unique dans un cluster) : un conteneur
 *   déplacé vers un autre nœud reste le même élément ;
 * - conteneur => ordinateur GLPI du même nom, sinon de la même adresse IP, s'il est unique ; aucun
 *   ordinateur n'est créé ni modifié ;
 * - nœud hors ligne ou illisible : rien n'est retiré à cette lecture ;
 * - l'API ne liste que les conteneurs que le jeton peut auditer (VM.Audit), sans erreur : un conteneur
 *   absent des listes est relu un par un, et retiré seulement si Proxmox VE ne le refuse pas (403).
 *
 * @phpstan-type Notice array{endpoint: string, code: string}
 * @phpstan-type ProxmoxReport array{status: int, version: string, nodes: int, linked_nodes: int, services: int,
 *     running: int, linked_containers: int, retired: int, templates: int, requests: int, errors: list<Notice>,
 *     warnings: list<Notice>}
 * @phpstan-type KnownRow array{id: int, name: string, node: string, networks: string, stopped_since: string}
 */
final class ProxmoxImporter
{
    /** Nœud du cluster hors ligne : ses conteneurs sont gardés tels quels. */
    public const WARNING_NODE_OFFLINE = 'pve_node_offline';

    /** Aucun conteneur visible avec ce jeton. */
    public const WARNING_NO_CONTAINER = 'pve_no_container';

    /** Conteneurs disparus des listes, mais lecture refusée : droit perdu, rien n'est retiré. */
    public const WARNING_HIDDEN = 'pve_hidden';

    /** Configuration de conteneurs illisible : analyse précédente gardée. */
    public const WARNING_CONFIG = 'pve_config';

    /** Modèles de conteneurs illisibles : liste précédente gardée. */
    public const WARNING_TEMPLATES = 'pve_templates';

    /** Échecs de suite, sur un nœud, après lesquels la même lecture n'y est plus tentée. */
    private const MAX_FAILURES = 3;

    /** Modèles enregistrés au plus par connexion. */
    private const MAX_TEMPLATES = 200;

    /** @var \Closure(Connection): ProxmoxClient */
    private \Closure $clientFactory;

    private ProxmoxClient $client;

    private InventoryStore $store;

    /** @var array<string, int> Échecs de suite par lecture et par nœud. */
    private array $failures = [];

    /** @var array<string, KnownRow> Conteneurs déjà enregistrés, par identifiant de service. */
    private array $known = [];

    /**
     * @param (\Closure(Connection): ProxmoxClient)|null $clientFactory
     */
    public function __construct(?\Closure $clientFactory = null)
    {
        $this->clientFactory = $clientFactory ?? static fn (Connection $connection): ProxmoxClient
            => $connection->getProxmoxClient();
    }

    /**
     * @return ProxmoxReport
     */
    public function import(Connection $connection): array
    {
        $this->store = new InventoryStore((string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')));
        $this->client = ($this->clientFactory)($connection);
        $this->failures = [];
        $this->known = self::knownContainers((int) $connection->getID());
        $report = [
            'status'            => Connection::STATUS_OK,
            'version'           => '',
            'nodes'             => 0,
            'linked_nodes'      => 0,
            'services'          => 0,
            'running'           => 0,
            'linked_containers' => 0,
            'retired'           => 0,
            'templates'         => 0,
            'requests'          => 0,
            'errors'            => [],
            'warnings'          => [],
        ];
        try {
            $report['version'] = $this->client->version();
            $nodes = $this->client->nodes();
        } catch (ProxmoxException $e) {
            $report['errors'][] = ['endpoint' => '', 'code' => $e->getMessage()];

            return $this->finish($connection, $report, Connection::STATUS_ERROR);
        }

        $online = [];
        $nodeRows = [];
        $computers = [];
        $containers = [];
        $complete = $nodes !== [];
        foreach ($nodes as $row) {
            $name = is_scalar($row['node'] ?? null) ? trim((string) $row['node']) : '';
            if ($name === '') {
                $complete = false;
                continue;
            }
            $isOnline = ($row['status'] ?? '') === 'online';
            $computers[$name] = $this->store->matchComputer($connection, $name);
            $nodeRows[$name] = $this->store->upsertNode(
                $connection,
                0,
                ProxmoxMapper::node($name, $isOnline),
                $computers[$name]
            );
            $report['nodes']++;
            if (!$isOnline) {
                $report['warnings'][] = ['endpoint' => $name, 'code' => self::WARNING_NODE_OFFLINE];
                $complete = false;
                continue;
            }
            $online[] = $name;
            try {
                $containers[$name] = $this->client->containers($name);
            } catch (ProxmoxException $e) {
                $report['errors'][] = ['endpoint' => $name, 'code' => $e->getMessage()];
                $complete = false;
            }
        }

        $seen = [];
        $unread = false;
        foreach ($containers as $node => $rows) {
            $node = (string) $node;
            foreach ($rows as $row) {
                $service = ProxmoxMapper::container($row);
                if ($service === null) {
                    continue;
                }
                $details = $this->read($node, $row, $service, $unread);
                if ($details !== []) {
                    $service = $details + $service;
                    $service += $this->identify($connection, $service, array_values($computers));
                    $report['linked_containers'] += $service['computers_id'] > 0 ? 1 : 0;
                    $service['lxc'] = (string) json_encode($service['lxc']);
                }
                $serviceId = $this->store->upsertService(
                    $connection,
                    0,
                    $node,
                    $service,
                    ['id' => 0, 'appliances_id' => 0]
                );
                $this->store->replacePlacement($serviceId, [$node => (int) $service['running_replicas']], $nodeRows);
                $seen[(string) $service['service_uid']] = $serviceId;
                $report['running'] += (int) $service['running_replicas'];
            }
        }
        $report['services'] = count($seen);
        if ($unread) {
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_CONFIG];
        }
        if ($complete) {
            $this->retire($connection, $seen, array_values($nodeRows), $online, $report);
            if ($seen === [] && $report['warnings'] === []) {
                $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_NO_CONTAINER];
            }
        }
        $this->templates($connection, $online, $complete, $report);

        return $this->finish($connection, $report, match (true) {
            $report['errors'] !== []   => Connection::STATUS_PARTIAL,
            $report['warnings'] !== [] => Connection::STATUS_WARNING,
            default                    => Connection::STATUS_OK,
        });
    }

    /**
     * Configuration et adresses d'un conteneur ; vide si elles n'ont pas pu être lues (l'analyse de la
     * lecture précédente est alors gardée).
     *
     * @param array<string, mixed> $row
     * @param array<string, mixed> $service
     * @return array<string, mixed>
     */
    private function read(string $node, array $row, array &$service, bool &$unread): array
    {
        $uid = (string) $service['service_uid'];
        $vmid = ProxmoxMapper::vmid($uid);
        $config = $this->attempt('config', $node, fn (): array => $this->client->config($node, $vmid));
        if ($config === null) {
            $unread = true;
            $service['networks'] = $this->known[$uid]['networks'] ?? '';

            return [];
        }
        $running = $service['state'] === ProxmoxMapper::STATE_RUNNING;
        // Adresses illisibles : celles de la configuration (fixes) servent seules.
        $interfaces = $running
            ? $this->attempt('interfaces', $node, fn (): array => $this->client->interfaces($node, $vmid)) ?? []
            : [];
        $since = $running || $service['state'] === ProxmoxMapper::STATE_TEMPLATE
            ? '' : (($this->known[$uid]['stopped_since'] ?? '') ?: $this->store->now());
        $details = ProxmoxMapper::details($row, $config, array_values($interfaces), $since);

        return [
            'networks'  => ProxmoxMapper::bridges($config),
            'hardening' => ProxmoxMapper::hardening($details, $this->store->now()),
            'lxc'       => $details,
        ];
    }

    /**
     * Ordinateur GLPI du conteneur, et système relevé par GLPI sur cet ordinateur.
     *
     * @param array<string, mixed> $service
     * @param list<int> $hosts Ordinateurs des nœuds : jamais ceux d'un conteneur.
     * @return array{computers_id: int, os_name: string, os_version: string, os_product: string}
     */
    private function identify(Connection $connection, array $service, array $hosts): array
    {
        $details = $service['lxc'];
        $computerId = $this->store->matchComputer($connection, (string) $service['name'], $details['ips']);
        if (in_array($computerId, $hosts, true)) {
            $computerId = 0;
        }
        [$name, $version] = ProxmoxInventory::operatingSystem($computerId);

        return ['computers_id' => $computerId] + ProxmoxMapper::system((string) $details['ostype'], $name, $version);
    }

    /**
     * Conteneurs et nœuds disparus, une fois toutes les listes lues. Un conteneur absent est relu : un
     * refus (403) veut dire que le jeton ne le voit plus, pas qu'il est supprimé.
     *
     * @param array<string, int> $seen Identifiant de service => fiche.
     * @param list<int> $nodeRows
     * @param list<string> $online
     * @param ProxmoxReport $report
     */
    private function retire(Connection $connection, array $seen, array $nodeRows, array $online, array &$report): void
    {
        $keep = array_values($seen);
        $refused = 0;
        foreach (array_diff_key($this->known, $seen) as $uid => $row) {
            $node = in_array($row['node'], $online, true) ? $row['node'] : ($online[0] ?? '');
            if ($refused < self::MAX_FAILURES && $this->isGone($node, ProxmoxMapper::vmid((string) $uid))) {
                continue;
            }
            $refused++;
            $keep[] = $row['id'];
        }
        if ($refused > 0) {
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_HIDDEN];
        }
        $connectionId = (int) $connection->getID();
        $report['retired'] = $this->store->retire(Service::getTable(), $connectionId, [], $keep);
        $this->store->retire(Node::getTable(), $connectionId, [], $nodeRows);
    }

    /**
     * Conteneur supprimé : Proxmox VE, qui vient de répondre pour toutes les listes, ne le connaît pas
     * (404) ou ne trouve pas sa configuration (500). Tout autre cas laisse le conteneur en place.
     */
    private function isGone(string $node, int $vmid): bool
    {
        try {
            $this->client->status($node, $vmid);
        } catch (ProxmoxException $e) {
            return in_array($e->getMessage(), [ProxmoxException::NOT_FOUND, ProxmoxException::SERVER_ERROR], true);
        }

        return false;
    }

    /**
     * Modèles de conteneurs des stockages (un stockage partagé n'est lu qu'une fois). La liste n'est
     * remplacée que si elle a été lue en entier.
     *
     * @param list<string> $online
     * @param ProxmoxReport $report
     */
    private function templates(Connection $connection, array $online, bool $complete, array &$report): void
    {
        global $DB;

        $templates = [];
        $shared = [];
        try {
            foreach ($online as $node) {
                foreach ($this->client->templateStorages($node) as $storage) {
                    $name = is_scalar($storage['storage'] ?? null) ? (string) $storage['storage'] : '';
                    if ($name === '' || isset($shared[$name])) {
                        continue;
                    }
                    if (ProxmoxMapper::flag($storage['shared'] ?? null)) {
                        $shared[$name] = true;
                    }
                    foreach ($this->client->templates($node, $name) as $row) {
                        $template = ProxmoxMapper::template($row);
                        if ($template !== null) {
                            $templates[] = $template + ['node' => isset($shared[$name]) ? '' : $node];
                        }
                    }
                }
            }
        } catch (ProxmoxException) {
            $report['warnings'][] = ['endpoint' => '', 'code' => self::WARNING_TEMPLATES];

            return;
        }
        $report['templates'] = count($templates);
        if ($complete) {
            $DB->update(Connection::getTable(), [
                'pve_templates' => (string) json_encode(array_slice($templates, 0, self::MAX_TEMPLATES)),
            ], ['id' => (int) $connection->getID()]);
        }
    }

    /**
     * Lecture facultative : null si elle échoue, ou si elle a déjà trop échoué sur ce nœud.
     *
     * @param \Closure(): array<mixed> $read
     * @return array<mixed>|null
     */
    private function attempt(string $what, string $node, \Closure $read): ?array
    {
        $key = $what . ':' . $node;
        if (($this->failures[$key] ?? 0) >= self::MAX_FAILURES) {
            return null;
        }
        try {
            $result = $read();
            $this->failures[$key] = 0;

            return $result;
        } catch (ProxmoxException) {
            $this->failures[$key] = ($this->failures[$key] ?? 0) + 1;

            return null;
        }
    }

    /**
     * @param ProxmoxReport $report
     * @return ProxmoxReport
     */
    private function finish(Connection $connection, array $report, int $status): array
    {
        $report['status'] = $status;
        $report['requests'] = $this->client->requests();
        $report['linked_nodes'] = $this->store->linkedNodes;
        $this->store->saveReport($connection, $report, $status);

        return $report;
    }

    /**
     * @return array<string, KnownRow>
     */
    private static function knownContainers(int $connectionId): array
    {
        global $DB;

        $known = [];
        $iterator = $DB->request([
            'SELECT' => ['id', 'name', 'service_uid', 'endpoint_name', 'networks', 'lxc'],
            'FROM'   => Service::getTable(),
            'WHERE'  => ['plugin_dockerinventory_connections_id' => $connectionId, 'is_retired' => 0],
        ]);
        foreach ($iterator as $row) {
            $details = json_decode((string) $row['lxc'], true);
            $known[(string) $row['service_uid']] = [
                'id'            => (int) $row['id'],
                'name'          => (string) $row['name'],
                'node'          => (string) $row['endpoint_name'],
                'networks'      => (string) $row['networks'],
                'stopped_since' => is_array($details) ? (string) ($details['stopped_since'] ?? '') : '',
            ];
        }

        return $known;
    }

    /**
     * « Tester la connexion » : version, nœuds et conteneurs visibles avec ce jeton. Avertissement si
     * aucun conteneur n'est visible ou si un nœud ne répond pas.
     *
     * @return array{ok: bool, message: string, warning?: bool}
     */
    public static function test(ProxmoxClient $client): array
    {
        try {
            $version = $client->version();
            $nodes = $client->nodes();
        } catch (ProxmoxException $e) {
            return ['ok' => false, 'message' => self::errorLabels()[$e->getMessage()] ?? $e->getMessage()];
        }
        $containers = 0;
        $problems = '';
        foreach ($nodes as $row) {
            $name = is_scalar($row['node'] ?? null) ? (string) $row['node'] : '';
            if (($row['status'] ?? '') !== 'online') {
                $problems .= ' ' . $name . ' : ' . self::warningLabels()[self::WARNING_NODE_OFFLINE];
                continue;
            }
            try {
                $containers += count($client->containers($name));
            } catch (ProxmoxException $e) {
                $problems .= ' ' . $name . ' : ' . (self::errorLabels()[$e->getMessage()] ?? $e->getMessage());
            }
        }
        if ($containers === 0) {
            $problems .= ' ' . self::warningLabels()[self::WARNING_NO_CONTAINER];
        }
        $message = sprintf(
            __(
                'Connexion réussie : Proxmox VE %1$s, %2$d nœud(s), %3$d conteneur(s) LXC visible(s).',
                'dockerinventory'
            ),
            $version,
            count($nodes),
            $containers
        ) . $problems;

        return ['ok' => true, 'message' => $message] + ($problems !== '' ? ['warning' => true] : []);
    }

    /**
     * Message du compte rendu d'un import.
     *
     * @param array<string, mixed> $report
     */
    public static function message(array $report): string
    {
        return sprintf(
            __(
                'Lecture terminée (%1$s) : %2$d conteneurs LXC sur %3$d nœuds, %4$d rattachés à un ordinateur, '
                . '%5$d retirés, %6$d modèles.',
                'dockerinventory'
            ),
            Connection::statusLabel((int) $report['status']),
            (int) ($report['services'] ?? 0),
            (int) ($report['nodes'] ?? 0),
            (int) ($report['linked_containers'] ?? 0),
            (int) ($report['retired'] ?? 0),
            (int) ($report['templates'] ?? 0)
        ) . Connection::warningsMessage($report) . Connection::errorsMessage($report);
    }

    /**
     * @return array<string, string>
     */
    public static function warningLabels(): array
    {
        return [
            self::WARNING_NODE_OFFLINE => __(
                'Nœud hors ligne : ses conteneurs sont gardés tels quels, rien n’est retiré.',
                'dockerinventory'
            ),
            self::WARNING_NO_CONTAINER => __(
                'Aucun conteneur LXC visible : vérifiez le rôle PVEAuditor du jeton sur /vms (voir le guide).',
                'dockerinventory'
            ),
            self::WARNING_HIDDEN => __(
                'Des conteneurs ne sont plus visibles avec ce jeton : ils sont gardés. '
                . 'Vérifiez son rôle PVEAuditor sur /vms (voir le guide).',
                'dockerinventory'
            ),
            self::WARNING_CONFIG => __(
                'Configuration de certains conteneurs non lue : leur analyse précédente est gardée.',
                'dockerinventory'
            ),
            self::WARNING_TEMPLATES => __(
                'Modèles de conteneurs non lus : liste précédente gardée.',
                'dockerinventory'
            ) . ' ' . __('Vérifiez le rôle PVEAuditor du jeton sur /storage (voir le guide).', 'dockerinventory'),
        ];
    }

    /**
     * @return array<string, string>
     */
    public static function errorLabels(): array
    {
        return [
            ProxmoxException::UNAUTHORIZED => __(
                'Jeton refusé par Proxmox VE (401) : vérifiez son identifiant, son secret et son expiration.',
                'dockerinventory'
            ),
            ProxmoxException::FORBIDDEN => __(
                'Lecture refusée au jeton (403) : vérifiez son rôle PVEAuditor (voir le guide).',
                'dockerinventory'
            ),
            ProxmoxException::NOT_FOUND => __(
                'Adresse introuvable (404) : indiquer un nœud Proxmox VE (port 8006 en général).',
                'dockerinventory'
            ),
            ProxmoxException::SERVER_ERROR => __(
                'Proxmox VE a répondu par une erreur interne (500).',
                'dockerinventory'
            ),
            ProxmoxException::PRIVATE_NETWORK => __(
                'Réseau privé refusé par GLPI : la ligne à ajouter est sur la fiche de la connexion.',
                'dockerinventory'
            ),
            ProxmoxException::CERTIFICATE => __(
                'Certificat de Proxmox VE non reconnu : coller le certificat d’autorité du cluster (voir le guide).',
                'dockerinventory'
            ),
            ProxmoxException::UNEXPECTED => __(
                'Réponse inattendue : est-ce bien l’API de Proxmox VE ?',
                'dockerinventory'
            ),
            ProxmoxException::UNREACHABLE => __(
                'Proxmox VE injoignable (réseau, nom, délai...).',
                'dockerinventory'
            ),
        ];
    }
}

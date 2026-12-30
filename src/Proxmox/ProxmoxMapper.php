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

use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;

/**
 * Conteneurs LXC et modèles de Proxmox VE (#82), fonctions pures : réponses de l'API => valeurs d'un
 * service, écarts de configuration, système et version.
 *
 * Champs lus de la configuration d'un conteneur (GET /nodes/{node}/lxc/{vmid}/config, décrits aussi dans
 * https://pve.proxmox.com/pve-docs/pct.1.html) : ostype, arch, cores, cpulimit, memory, swap, rootfs,
 * tags, net[n], mp[n], features, unprivileged, onboot, lxc. Jamais lus : description, env (variables
 * d'environnement), entrypoint, hookscript.
 *
 * L'API ne donne pas la version du système d'un conteneur, seulement sa famille (ostype) : la version
 * vient de l'ordinateur GLPI rattaché, sinon elle reste inconnue.
 *
 * @phpstan-type System array{os_name: string, os_version: string, os_product: string}
 * @phpstan-type Template array{volid: string, name: string, product: string, version: string}
 */
final class ProxmoxMapper
{
    /** Nature du service (colonne `kind`). */
    public const KIND = 'lxc';

    /** Rôle d'un nœud Proxmox VE (colonne `role`). */
    public const NODE_ROLE = 'proxmox';

    /** État d'un conteneur converti en modèle (« template: 1 »). */
    public const STATE_TEMPLATE = 'template';

    public const STATE_RUNNING = 'running';

    /** Un conteneur au démarrage automatique est signalé après autant de jours vu arrêté. */
    public const STOPPED_DAYS = 30;

    private const UID_PREFIX = 'pve:';

    /**
     * Début du nom d'un système (en minuscules) => produit de la source des cycles de vie. Les plus
     * précis d'abord. Sert au nom du système relevé par GLPI.
     */
    private const PRODUCTS = [
        'centos stream' => 'centos-stream',
        'centos'        => 'centos',
        'rocky'         => 'rocky-linux',
        'alma'          => 'almalinux',
        'debian'        => 'debian',
        'devuan'        => 'devuan',
        'ubuntu'        => 'ubuntu',
        'fedora'        => 'fedora',
        'opensuse'      => 'opensuse',
        'alpine'        => 'alpine-linux',
        'nixos'         => 'nixos',
    ];

    /** Familles (ostype) qui couvrent plusieurs systèmes. */
    private const FAMILIES = ['centos' => ['centos', 'centos-stream', 'rocky-linux', 'almalinux']];

    public static function serviceUid(int $vmid): string
    {
        return self::UID_PREFIX . $vmid;
    }

    /**
     * Identifiant du conteneur dans un service enregistré, 0 s'il n'en est pas un.
     */
    public static function vmid(string $serviceUid): int
    {
        return str_starts_with($serviceUid, self::UID_PREFIX)
            ? (int) substr($serviceUid, strlen(self::UID_PREFIX)) : 0;
    }

    /**
     * Nœud, enregistré comme hôte des conteneurs. Sa version n'est pas suivie ici.
     *
     * @return array{node_uid: string, hostname: string, role: string, availability: string, state: string,
     *     engine_version: string, address: string}
     */
    public static function node(string $name, bool $online): array
    {
        return [
            'node_uid'       => $name,
            'hostname'       => $name,
            'role'           => self::NODE_ROLE,
            'availability'   => 'active',
            'state'          => $online ? 'ready' : 'down',
            'engine_version' => '',
            'address'        => '',
        ];
    }

    /**
     * Valeurs communes d'un conteneur, d'après la liste du nœud.
     *
     * @param array<string, mixed> $row Élément de GET /nodes/{node}/lxc.
     * @return array<string, mixed>|null Null sans identifiant.
     */
    public static function container(array $row): ?array
    {
        $vmid = (int) self::str($row['vmid'] ?? null);
        if ($vmid <= 0) {
            return null;
        }
        $isTemplate = self::flag($row['template'] ?? null);
        $state = $isTemplate ? self::STATE_TEMPLATE : mb_substr(self::str($row['status'] ?? null), 0, 64);
        $name = self::str($row['name'] ?? null);

        return [
            'service_uid'      => self::serviceUid($vmid),
            'name'             => mb_substr($name !== '' ? $name : 'CT ' . $vmid, 0, 255),
            'stack_name'       => '',
            'kind'             => self::KIND,
            'image'            => '',
            'tag'              => '',
            'digest'           => '',
            'mode'             => '',
            'replicas'         => $isTemplate ? 0 : 1,
            'running_replicas' => $state === self::STATE_RUNNING ? 1 : 0,
            'ports'            => '',
            'networks'         => '',
            'secrets'          => '',
            'state'            => $state,
        ];
    }

    /**
     * Détail d'un conteneur, d'après sa configuration.
     *
     * @param array<string, mixed> $row Élément de GET /nodes/{node}/lxc.
     * @param array<mixed> $config Réponse de GET /nodes/{node}/lxc/{vmid}/config.
     * @param list<array<string, mixed>> $interfaces Réponse de GET /nodes/{node}/lxc/{vmid}/interfaces.
     * @param string $stoppedSince Première lecture qui l'a vu arrêté, vide s'il tourne.
     * @return array<string, mixed>
     */
    public static function details(
        array $row,
        #[\SensitiveParameter] array $config,
        array $interfaces,
        string $stoppedSince
    ): array {
        $features = self::properties(self::str($config['features'] ?? null), '');
        $rootfs = self::properties(self::str($config['rootfs'] ?? null), 'volume');
        $tags = self::str($config['tags'] ?? $row['tags'] ?? null);

        return [
            'vmid'          => (int) self::str($row['vmid'] ?? null),
            'ostype'        => self::str($config['ostype'] ?? null),
            'arch'          => self::str($config['arch'] ?? null),
            'cores'         => (int) self::str($config['cores'] ?? null),
            'cpulimit'      => (float) self::str($config['cpulimit'] ?? null),
            'memory'        => (int) self::str($config['memory'] ?? null),
            'swap'          => (int) self::str($config['swap'] ?? null),
            'disk'          => $rootfs['size'] ?? '',
            'ips'           => self::addresses($config, $interfaces),
            'tags'          => preg_split('/[;,\s]+/', $tags, -1, PREG_SPLIT_NO_EMPTY) ?: [],
            'onboot'        => self::flag($config['onboot'] ?? null),
            'privileged'    => !self::flag($config['unprivileged'] ?? null),
            'nesting'       => self::flag($features['nesting'] ?? null),
            'host_mounts'   => self::hostMounts($config),
            'stopped_since' => $stoppedSince,
        ];
    }

    /**
     * Écarts de configuration d'un conteneur (signalement seulement).
     *
     * @param array<string, mixed> $details details().
     */
    public static function hardening(array $details, string $now): string
    {
        $since = (string) $details['stopped_since'];
        $long = $details['onboot'] && $since !== ''
            && strtotime($now) - strtotime($since) >= self::STOPPED_DAYS * 86400;

        return HardeningMapper::encode(HardeningMapper::fromLxc(
            (bool) $details['privileged'],
            (bool) $details['nesting'],
            $details['host_mounts'],
            $long ? substr($since, 0, 10) : ''
        ));
    }

    /**
     * Ponts réseau d'un conteneur (net[n], « bridge=vmbr0 »).
     *
     * @param array<mixed> $config
     */
    public static function bridges(#[\SensitiveParameter] array $config): string
    {
        return implode(', ', array_keys(array_flip(array_filter(array_column(self::networks($config), 'bridge')))));
    }

    /**
     * Répertoires de l'hôte montés dans le conteneur : points de montage mp[n] dont le volume est un
     * chemin absolu (et non « stockage:volume »), et lignes lxc.mount.entry de la configuration de bas
     * niveau (format fstab, https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html).
     *
     * @param array<mixed> $config
     * @return list<string>
     */
    public static function hostMounts(#[\SensitiveParameter] array $config): array
    {
        $paths = [];
        foreach (self::indexed($config, 'mp') as $value) {
            $paths[] = self::properties($value, 'volume')['volume'] ?? '';
        }
        foreach (is_array($config['lxc'] ?? null) ? $config['lxc'] : [] as $entry) {
            if (is_array($entry) && self::str($entry[0] ?? null) === 'lxc.mount.entry') {
                $paths[] = (string) strtok(self::str($entry[1] ?? null), " \t");
            }
        }

        return array_values(array_unique(array_filter(
            $paths,
            static fn (string $path): bool => str_starts_with($path, '/')
        )));
    }

    /**
     * Adresses IP des interfaces déclarées du conteneur (net[n]), lues sur le conteneur démarré, sinon
     * dans sa configuration (adresses fixes). Les autres interfaces (ponts Docker internes, boucle
     * locale) sont ignorées : elles rattacheraient le conteneur à un autre ordinateur.
     *
     * @param array<mixed> $config
     * @param list<array<string, mixed>> $interfaces
     * @return list<string>
     */
    public static function addresses(#[\SensitiveParameter] array $config, array $interfaces): array
    {
        $networks = self::networks($config);
        $names = array_column($networks, 'name');
        $found = [];
        foreach ($interfaces as $interface) {
            if (!in_array(self::str($interface['name'] ?? null), $names, true)) {
                continue;
            }
            $found[] = self::str($interface['inet'] ?? null);
            $found[] = self::str($interface['inet6'] ?? null);
            foreach (is_array($interface['ip-addresses'] ?? null) ? $interface['ip-addresses'] : [] as $address) {
                $found[] = is_array($address) ? self::str($address['ip-address'] ?? null) : '';
            }
        }
        if (array_filter($found) === []) {
            foreach ($networks as $network) {
                $found[] = $network['ip'] ?? '';
                $found[] = $network['ip6'] ?? '';
            }
        }
        $addresses = [];
        foreach ($found as $address) {
            // « 192.0.2.10/24 » ; « dhcp », « auto » et « manual » ne sont pas des adresses.
            $ip = strtolower(explode('/', $address, 2)[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false && !str_starts_with($ip, 'fe80:')) {
                $addresses[$ip] = true;
            }
        }

        return array_map('strval', array_keys($addresses));
    }

    /**
     * Système d'un conteneur : famille donnée par Proxmox VE, nom et version relevés par GLPI sur
     * l'ordinateur rattaché. Un système GLPI d'une autre famille est ignoré (mauvais rattachement).
     *
     * @return System
     */
    public static function system(string $ostype, string $glpiName = '', string $glpiVersion = ''): array
    {
        $unknown = ['os_name' => mb_substr($ostype, 0, 64), 'os_version' => '', 'os_product' => ''];
        $product = self::productOf($glpiName);
        $expected = self::FAMILIES[$ostype] ?? array_filter([self::productOf($ostype)]);
        if ($product === '' || ($expected !== [] && !in_array($product, $expected, true))) {
            return $unknown;
        }
        // « 12 (bookworm) », « 22.04.4 LTS », ou version dans le nom (« Debian GNU/Linux 12 »).
        if (
            preg_match('/\d+(?:\.\d+)*/', $glpiVersion, $m) !== 1
            && preg_match('/\d+(?:\.\d+)*/', $glpiName, $m) !== 1
        ) {
            return ['os_name' => mb_substr($glpiName, 0, 64)] + $unknown;
        }

        return ['os_name' => mb_substr($glpiName, 0, 64), 'os_version' => $m[0], 'os_product' => $product];
    }

    /**
     * Modèle de conteneur (« local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst », exemples dans
     * https://pve.proxmox.com/pve-docs/chapter-pct.html#pct_container_images) : système et version lus
     * dans son nom. Un nom d'une autre forme reste sans version, jamais deviné.
     *
     * @param array<string, mixed> $row Élément de GET /nodes/{node}/storage/{storage}/content.
     * @return Template|null
     */
    public static function template(array $row): ?array
    {
        $volid = self::str($row['volid'] ?? null);
        if (preg_match('#^[^:/]+:vztmpl/(.+)$#', $volid, $m) !== 1) {
            return null;
        }
        $template = ['volid' => $volid, 'name' => $m[1], 'product' => '', 'version' => ''];
        if (preg_match('/^([a-z]+)-(\d+(?:\.\d+)*)(-stream)?-[a-z]/', $m[1], $n) === 1) {
            $template['product'] = self::productOf($n[1] . (isset($n[3]) ? ' stream' : ''));
            $template['version'] = $n[2];
        }

        return $template;
    }

    public static function flag(mixed $value): bool
    {
        return in_array(self::str($value), ['1', 'yes', 'on', 'true'], true);
    }

    private static function productOf(string $name): string
    {
        $name = strtolower(trim($name));
        foreach (self::PRODUCTS as $prefix => $product) {
            if (str_starts_with($name, $prefix)) {
                return $product;
            }
        }

        return '';
    }

    /**
     * @param array<mixed> $config
     * @return list<array<string, string>>
     */
    private static function networks(#[\SensitiveParameter] array $config): array
    {
        return array_map(
            static fn (string $value): array => self::properties($value, 'name'),
            self::indexed($config, 'net')
        );
    }

    /**
     * Valeurs des clés numérotées (« mp0 », « mp1 »...).
     *
     * @param array<mixed> $config
     * @return list<string>
     */
    private static function indexed(#[\SensitiveParameter] array $config, string $prefix): array
    {
        $values = [];
        foreach ($config as $key => $value) {
            if (preg_match('/^' . $prefix . '\d+$/', (string) $key) === 1) {
                $values[] = self::str($value);
            }
        }

        return $values;
    }

    /**
     * Chaîne de propriétés de Proxmox VE : « valeur,cle=valeur » ; la première sans clé va à $default.
     *
     * @return array<string, string>
     */
    private static function properties(string $text, string $default): array
    {
        $properties = [];
        foreach (explode(',', $text) as $part) {
            $pair = explode('=', $part, 2);
            if (count($pair) === 2) {
                $properties[trim($pair[0])] = trim($pair[1]);
            } elseif ($default !== '' && $part !== '') {
                $properties[$default] ??= trim($part);
            }
        }

        return $properties;
    }

    private static function str(mixed $value): string
    {
        return match (true) {
            $value === true  => '1',
            is_scalar($value) => trim((string) $value),
            default          => '',
        };
    }
}

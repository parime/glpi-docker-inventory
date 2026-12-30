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

namespace GlpiPlugin\Dockerinventory\Platform;

/**
 * Plateforme elle-même (#201) : versions du serveur Kubernetes, des kubelets, du runtime de
 * conteneurs et de Docker Engine, décalage de version et API retirées. Fonctions pures, sans GLPI.
 *
 * Sources officielles (rien n'est deviné en dehors) :
 * - décalage de version : https://kubernetes.io/releases/version-skew-policy/ (le kubelet n'est
 *   jamais plus récent que le serveur d'API ; il peut avoir jusqu'à trois versions mineures de
 *   retard, deux seulement pour un kubelet antérieur à la 1.25) ;
 * - API retirées : https://kubernetes.io/docs/reference/using-api/deprecation-guide/ (seulement les
 *   types d'objets que l'import lit) ;
 * - apiVersion utilisée par un client : champ metadata.managedFields
 *   (https://kubernetes.io/docs/reference/using-api/server-side-apply/) et annotation
 *   « kubectl.kubernetes.io/last-applied-configuration »
 *   (https://kubernetes.io/docs/reference/labels-annotations-taints/). Le serveur d'API convertit
 *   l'apiVersion des objets listés : elle ne dit rien de ce que les manifestes utilisent.
 *
 * @phpstan-type Version array{version: string, numbers: list<int>, suffix: string}
 * @phpstan-type Migration array{kind: string, namespace: string, name: string, api_version: string,
 *     removed_in: string, source: string, manager: string}
 */
final class PlatformRules
{
    public const COMPONENT_SERVER = 'server';
    public const COMPONENT_KUBELET = 'kubelet';
    public const COMPONENT_RUNTIME = 'runtime';
    public const COMPONENT_DOCKER = 'docker';

    public const PRODUCT_KUBERNETES = 'kubernetes';
    public const PRODUCT_CONTAINERD = 'containerd';
    public const PRODUCT_DOCKER = 'docker-engine';

    public const SKEW_NEWER = 'newer';
    public const SKEW_TOO_OLD = 'too_old';

    public const SOURCE_MANAGED_FIELDS = 'managed_fields';
    public const SOURCE_LAST_APPLIED = 'last_applied';

    public const DEPRECATION_GUIDE = 'https://kubernetes.io/docs/reference/using-api/deprecation-guide/';
    public const SKEW_POLICY = 'https://kubernetes.io/releases/version-skew-policy/';

    private const LAST_APPLIED = 'kubectl.kubernetes.io/last-applied-configuration';

    /**
     * Type d'objet lu par l'import => apiVersion retirée => version de Kubernetes qui ne la sert
     * plus (guide officiel de migration des API dépréciées).
     */
    public const REMOVED_APIS = [
        'deployment'  => ['extensions/v1beta1' => '1.16', 'apps/v1beta1' => '1.16', 'apps/v1beta2' => '1.16'],
        'statefulset' => ['apps/v1beta1' => '1.16', 'apps/v1beta2' => '1.16'],
        'daemonset'   => ['extensions/v1beta1' => '1.16', 'apps/v1beta2' => '1.16'],
        'replicaset'  => ['extensions/v1beta1' => '1.16', 'apps/v1beta1' => '1.16', 'apps/v1beta2' => '1.16'],
        'cronjob'     => ['batch/v1beta1' => '1.25'],
        'ingress'     => ['extensions/v1beta1' => '1.22', 'networking.k8s.io/v1beta1' => '1.22'],
    ];

    /**
     * « v1.31.4+k3s1 » => 1.31.4 et suffixe « +k3s1 » (version construite par une distribution) ;
     * null sans numéro de version.
     *
     * @return Version|null
     */
    public static function version(string $text): ?array
    {
        if (preg_match('/^v?(\d{1,4}(?:\.\d{1,6}){0,3})([+~\-][0-9A-Za-z.+~\-_]*)?$/', trim($text), $m) !== 1) {
            return null;
        }

        return [
            'version' => $m[1],
            'numbers' => array_map('intval', explode('.', $m[1])),
            'suffix'  => $m[2] ?? '',
        ];
    }

    /**
     * Version d'un nœud Kubernetes enregistrée par l'import : « v1.31.4 (containerd://1.7.2) ».
     *
     * @return array{kubelet: string, runtime: string, runtime_version: string}
     */
    public static function nodeVersions(string $engineVersion): array
    {
        $result = ['kubelet' => trim($engineVersion), 'runtime' => '', 'runtime_version' => ''];
        if (preg_match('/^(.*?)\s*\(([a-z0-9.\-]+):\/\/([^)]*)\)?$/i', trim($engineVersion), $m) === 1) {
            $result = ['kubelet' => trim($m[1]), 'runtime' => strtolower($m[2]), 'runtime_version' => trim($m[3])];
        }

        return $result;
    }

    /**
     * Produit de la source des cycles de vie d'un composant, vide sans calendrier connu (CRI-O, Podman...).
     */
    public static function product(string $component, string $runtime = ''): string
    {
        return match ($component) {
            self::COMPONENT_SERVER, self::COMPONENT_KUBELET => self::PRODUCT_KUBERNETES,
            self::COMPONENT_DOCKER => self::PRODUCT_DOCKER,
            self::COMPONENT_RUNTIME => match ($runtime) {
                'containerd' => self::PRODUCT_CONTAINERD,
                'docker'     => self::PRODUCT_DOCKER,
                default      => '',
            },
            default => '',
        };
    }

    /**
     * Écart de version hors politique entre le serveur d'API et un kubelet ; null si conforme ou
     * non comparable.
     */
    public static function skew(string $server, string $kubelet): ?string
    {
        $api = self::version($server);
        $node = self::version($kubelet);
        if ($api === null || $node === null || count($api['numbers']) < 2 || count($node['numbers']) < 2) {
            return null;
        }
        [$apiMajor, $apiMinor] = $api['numbers'];
        [$major, $minor] = $node['numbers'];
        if ([$major, $minor] > [$apiMajor, $apiMinor]) {
            return self::SKEW_NEWER;
        }
        if ($major !== $apiMajor) {
            return self::SKEW_TOO_OLD;
        }
        $allowed = $major === 1 && $minor < 25 ? 2 : 3;

        return $apiMinor - $minor > $allowed ? self::SKEW_TOO_OLD : null;
    }

    /**
     * La version du serveur ne sert-elle déjà plus une API retirée en $removedIn ?
     */
    public static function isRemovedOn(string $server, string $removedIn): bool
    {
        $api = self::version($server);
        $removed = self::version($removedIn);

        return $api !== null && $removed !== null
            && array_slice($api['numbers'], 0, 2) >= $removed['numbers'];
    }

    /**
     * Objets d'une liste dont un client utilise une apiVersion retirée : une entrée par objet et par
     * apiVersion. Seuls l'apiVersion et le nom du gestionnaire de champs sont retenus, jamais le
     * reste du manifeste appliqué. Un ReplicaSet géré par un Deployment est écarté (le Deployment
     * le représente).
     *
     * @param string $kind Clé de REMOVED_APIS.
     * @param list<array<string, mixed>> $items
     * @param (callable(string): bool)|null $excluded Namespace ignoré par la connexion.
     * @return list<Migration>
     */
    public static function migrations(string $kind, array $items, ?callable $excluded = null): array
    {
        $removed = self::REMOVED_APIS[$kind] ?? [];
        $result = [];
        foreach ($items as $item) {
            $metadata = self::arr($item['metadata'] ?? null);
            $name = self::str($metadata['name'] ?? null);
            $namespace = self::str($metadata['namespace'] ?? null);
            if ($name === '' || ($excluded !== null && $excluded($namespace))) {
                continue;
            }
            if ($kind === 'replicaset' && self::isControlled($metadata)) {
                continue;
            }
            $found = [];
            foreach (self::arr($metadata['managedFields'] ?? null) as $entry) {
                $entry = self::arr($entry);
                $api = self::str($entry['apiVersion'] ?? null);
                if (isset($removed[$api])) {
                    $found[$api] ??= [self::SOURCE_MANAGED_FIELDS, self::str($entry['manager'] ?? null)];
                }
            }
            $applied = self::str(self::arr($metadata['annotations'] ?? null)[self::LAST_APPLIED] ?? null);
            if ($applied !== '') {
                $api = self::str(self::arr(json_decode($applied, true))['apiVersion'] ?? null);
                if (isset($removed[$api])) {
                    // Manifeste appliqué : la preuve la plus directe d'un fichier à corriger.
                    $found[$api] = [self::SOURCE_LAST_APPLIED, $found[$api][1] ?? ''];
                }
            }
            foreach ($found as $api => [$source, $manager]) {
                $result[] = [
                    'kind'        => $kind,
                    'namespace'   => mb_substr($namespace, 0, 255),
                    'name'        => mb_substr($name, 0, 255),
                    'api_version' => (string) $api,
                    'removed_in'  => $removed[$api],
                    'source'      => $source,
                    'manager'     => mb_substr($manager, 0, 128),
                ];
            }
        }

        return $result;
    }

    /**
     * @param array<mixed> $metadata
     */
    private static function isControlled(array $metadata): bool
    {
        foreach (self::arr($metadata['ownerReferences'] ?? null) as $owner) {
            if ((self::arr($owner)['controller'] ?? false) === true) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<mixed>
     */
    private static function arr(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }

    private static function str(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }
}

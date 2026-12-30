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

namespace GlpiPlugin\Dockerinventory\Drift;

use GlpiPlugin\Dockerinventory\Portainer\PortainerMapper;
use Symfony\Component\Yaml\Yaml;

/**
 * Fichier Compose d'une stack (#87) réduit à ce que la comparaison utilise : image, étiquette (tag),
 * empreinte et réplicas de chaque service. Aucune autre valeur du fichier (variables d'environnement,
 * commandes, étiquettes Docker...) ne sort de cette classe, pas même dans un message d'erreur : celui
 * de l'analyseur YAML cite une ligne du fichier, il n'est donc jamais repris.
 *
 * Spécification Compose :
 * - services (image, scale, extends, profiles) : https://docs.docker.com/reference/compose-file/services/
 * - deploy (mode, replicas) : https://docs.docker.com/reference/compose-file/deploy/
 * - variables ${VAR:-défaut} : https://docs.docker.com/reference/compose-file/interpolation/
 *
 * Une valeur impossible à établir (variable inconnue, image construite sur place, « extends ») porte
 * une raison : elle s'affiche « Non vérifié », jamais « Conforme ».
 *
 * @phpstan-type Declared array{image: string, tag: string, digest: string, image_reason: string,
 *     mode: string, replicas: int, replicas_reason: string, optional: bool}
 */
final class ComposeFile
{
    /** Le fichier n'est pas un fichier Compose lisible. */
    public const INVALID = 'file_invalid';

    /** Variable sans valeur connue, ou valeur qui n'est pas une image ou un nombre. */
    public const UNRESOLVED = 'unresolved';

    /** Image construite depuis un Dockerfile, sans nom d'image déclaré. */
    public const BUILT = 'built';

    /** Valeur héritée d'un autre service ou d'un autre fichier (« extends »). */
    public const EXTENDED = 'extended';

    public const MODE_REPLICATED = 'replicated';
    public const MODE_GLOBAL = 'global';
    public const MODE_JOB = 'job';

    /** Fichier plus grand : non lu (un fichier Compose fait quelques Ko). */
    private const MAX_BYTES = 1048576;

    /** Référence d'image Docker : hôte, chemin, tag et empreinte ; ni protocole ni identifiants. */
    private const REFERENCE = '~^[a-z0-9][a-z0-9._-]*(?::\d+)?(?:/[a-z0-9][a-z0-9._-]*)*'
        . '(?::[a-z0-9_][a-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$~iD';

    /** $$, $VAR, ${VAR}, ${VAR:-défaut}, ${VAR-défaut}, ${VAR:?message}, ${VAR:+valeur}... */
    private const VARIABLE = '~\$(?:(?<escaped>\$)|(?<bare>[a-z_][a-z0-9_]*)'
        . '|\{(?<name>[a-z_][a-z0-9_]*)(?:(?<operator>:?[-?+])(?<word>[^{}]*))?\})~i';

    /**
     * @param array<string, Declared> $services Nom du service dans le fichier => valeurs déclarées.
     * @param bool $complete Faux si le fichier en inclut d'autres (« include »), que Portainer ne donne pas.
     */
    private function __construct(public readonly array $services, public readonly bool $complete)
    {
    }

    /**
     * @param array<string, string> $variables Variables de la stack, pour l'image et les réplicas seulement.
     * @param bool $swarm Déployé par « docker stack deploy » (« scale » ignoré, mode global possible).
     * @return self|null Null si le contenu n'est pas un fichier Compose lisible.
     */
    public static function parse(
        #[\SensitiveParameter] string $content,
        #[\SensitiveParameter] array $variables,
        bool $swarm
    ): ?self {
        if ($content === '' || strlen($content) > self::MAX_BYTES || !class_exists(Yaml::class)) {
            return null;
        }
        try {
            $data = Yaml::parse($content, Yaml::PARSE_CUSTOM_TAGS);
        } catch (\Throwable) {
            return null;
        }
        if (!is_array($data) || !is_array($data['services'] ?? null)) {
            return null;
        }
        $services = [];
        foreach ($data['services'] as $name => $service) {
            // Noms admis par Compose ; un autre nom ne correspondrait à aucun service en place.
            if (preg_match('/^[a-zA-Z0-9._-]+$/D', (string) $name) === 1 && is_array($service)) {
                $services[(string) $name] = self::declared($service, $variables, $swarm);
            }
        }

        return new self($services, !isset($data['include']));
    }

    /**
     * @param array<mixed> $service
     * @param array<string, string> $variables
     * @return Declared
     */
    private static function declared(array $service, array $variables, bool $swarm): array
    {
        $extended = isset($service['extends']);
        $deploy = is_array($service['deploy'] ?? null) ? $service['deploy'] : [];
        $declared = ['image' => '', 'tag' => '', 'digest' => '', 'image_reason' => ''];
        if (isset($service['image'])) {
            $reference = self::interpolate($service['image'], $variables);
            if ($reference !== null && preg_match(self::REFERENCE, $reference) === 1) {
                $declared = PortainerMapper::parseImage($reference) + $declared;
            } else {
                $declared['image_reason'] = self::UNRESOLVED;
            }
        } else {
            $declared['image_reason'] = match (true) {
                $extended                 => self::EXTENDED,
                isset($service['build'])  => self::BUILT,
                default                   => self::UNRESOLVED,
            };
        }

        // Compose : « scale » l'emporte sur deploy.replicas et le mode global n'existe que dans Swarm.
        $count = ($swarm ? null : ($service['scale'] ?? null)) ?? $deploy['replicas'] ?? null;
        $mode = $swarm ? self::mode($deploy['mode'] ?? null, $variables) : self::MODE_REPLICATED;
        $replicas = $count === null ? '1' : self::interpolate($count, $variables);
        $known = $mode !== null && $replicas !== null && preg_match('/^\d{1,6}$/D', $replicas) === 1;

        return $declared + [
            'mode'            => $mode ?? self::MODE_REPLICATED,
            'replicas'        => $known ? (int) $replicas : 0,
            'replicas_reason' => match (true) {
                $extended && $count === null && !isset($deploy['mode']) => self::EXTENDED,
                $known  => '',
                default => self::UNRESOLVED,
            },
            // Service d'un profil : démarré seulement à la demande, son absence n'est pas une dérive.
            'optional'        => isset($service['profiles']),
        ];
    }

    /**
     * @param array<string, string> $variables
     */
    private static function mode(mixed $value, array $variables): ?string
    {
        return match ($value === null ? self::MODE_REPLICATED : self::interpolate($value, $variables)) {
            'replicated'                   => self::MODE_REPLICATED,
            'global'                       => self::MODE_GLOBAL,
            'replicated-job', 'global-job' => self::MODE_JOB,
            default                        => null,
        };
    }

    /**
     * Valeur avec ses variables remplacées. Null si une variable n'a ni valeur ni défaut : elle peut
     * venir d'un fichier que Portainer ne donne pas, la deviner serait faux.
     *
     * @param array<string, string> $variables
     */
    private static function interpolate(mixed $value, array $variables): ?string
    {
        if (!is_scalar($value)) {
            return null;
        }
        $unknown = false;
        $result = preg_replace_callback(
            self::VARIABLE,
            static function (array $match) use ($variables, &$unknown): string {
                if ($match['escaped'] !== null) {
                    return '$';
                }
                $current = $variables[$match['bare'] ?? $match['name']] ?? null;
                $operator = (string) $match['operator'];
                $word = (string) $match['word'];
                // Avec « : », une variable vide compte comme absente.
                $isSet = $current !== null && ($current !== '' || !str_starts_with($operator, ':'));
                if (str_ends_with($operator, '+')) {
                    return $isSet ? $word : '';
                }
                if ($isSet) {
                    return $current;
                }
                if (str_ends_with($operator, '-')) {
                    return $word;
                }
                $unknown = true;

                return '';
            },
            (string) $value,
            -1,
            $count,
            PREG_UNMATCHED_AS_NULL
        );

        return $unknown || $result === null ? null : trim($result);
    }
}

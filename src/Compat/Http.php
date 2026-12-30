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

namespace GlpiPlugin\Dockerinventory\Compat;

/**
 * Requête GET sortante par le client HTTP de GLPI lui-même, en GLPI 11 (méthode getGuzzleClient de Toolbox)
 * comme en GLPI 12 (Glpi\Toolbox\HttpClient, qui l'a remplacé) : les deux appliquent le proxy
 * configuré dans GLPI. Les redirections ne sont jamais suivies (une redirection pourrait envoyer
 * la clé d'API vers un autre serveur). Un certificat d'autorité propre à la connexion (cluster
 * Kubernetes à autorité privée) peut être donné : il remplace alors les autorités du système pour
 * cette requête seulement. Avant tout appel, l'adresse doit être autorisée par GLPI 11
 * (GLPI_SERVERSIDE_URL_ALLOWLIST, voir isAllowedByGlpi()) ; comme les redirections ne sont pas
 * suivies, aucune autre adresse n'est jamais jointe.
 */
final class Http
{
    /**
     * Code d'erreur commun à toutes les sources : adresse refusée par la liste des adresses
     * autorisées de GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST).
     */
    public const URL_NOT_ALLOWED = 'url_not_allowed';

    /**
     * L'administrateur de GLPI autorise-t-il les appels sortants vers cette adresse ? En GLPI 11, la
     * constante GLPI_SERVERSIDE_URL_ALLOWLIST (config/local_define.php), lue par
     * Toolbox::isUrlSafe(), s'applique aux webhooks, flux RSS et calendriers du cœur : le plugin la
     * respecte de même, en plus des contrôles de chaque source (HTTPS, identifiants, réseaux
     * privés), sur le protocole, l'hôte, le chemin et la requête. Le port et les identifiants ne sont
     * pas soumis à la liste (voir normalizeForAllowlist()) : la liste par défaut de GLPI refuse tout
     * port explicite et couperait les connecteurs existants (Portainer sur 9443, API Kubernetes sur
     * 6443). GLPI 12 a retiré cette liste et Toolbox::isUrlSafe() : les réseaux privés y sont refusés
     * par le client du cœur (GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS).
     *
     * @param list<string>|null $allowlist Liste d'expressions (tests) ; null : celle de GLPI.
     */
    public static function isAllowedByGlpi(string $url, ?array $allowlist = null): bool
    {
        if (method_exists(\Toolbox::class, 'isUrlSafe')) {
            $normalized = self::normalizeForAllowlist($url);

            return $allowlist === null
                ? \Toolbox::isUrlSafe($normalized)
                : \Toolbox::isUrlSafe($normalized, $allowlist);
        }

        return true;
    }

    /**
     * Copie de l'adresse soumise à la liste de GLPI : protocole://hôte[/chemin][?requête], sans port
     * ni identifiants (crochets d'une adresse IPv6 conservés). La requête réelle utilise toujours
     * l'adresse d'origine. Une adresse illisible est rendue telle quelle (la liste la refuse).
     */
    public static function normalizeForAllowlist(string $url): string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || $parts['host'] === '') {
            return $url;
        }

        return $parts['scheme'] . '://' . $parts['host']
            . ($parts['path'] ?? '')
            . (isset($parts['query']) ? '?' . $parts['query'] : '');
    }

    /**
     * Message affiché pour le code URL_NOT_ALLOWED (test de connexion, import, actions automatiques).
     */
    public static function urlNotAllowedLabel(): string
    {
        return __(
            'Adresse refusée par GLPI : son protocole ou son hôte ne figure pas dans la liste '
                . 'GLPI_SERVERSIDE_URL_ALLOWLIST (config/local_define.php).',
            'dockerinventory'
        );
    }

    /**
     * Code stable d'un échec d'appel, commun aux sources qui lisent le code HTTP dans le message du
     * client (Portainer, Traefik, WUD, registres, cycle de vie) : refus de la liste de GLPI 11, puis
     * réseau privé refusé par GLPI 12, puis le premier code HTTP de $byStatus trouvé dans le message
     * (dans l'ordre donné ; « 5xx » couvre toute la classe), sinon $default. Le texte d'origine
     * n'est jamais rendu (il pourrait contenir la clé d'API ou une réponse arbitraire du serveur).
     *
     * @param array<int|string, string> $byStatus Code HTTP (401, « 5xx ») => code de la source.
     */
    public static function failureCode(
        \Throwable $e,
        string $privateNetwork,
        array $byStatus,
        string $default
    ): string {
        if ($e instanceof UrlNotAllowedException) {
            return self::URL_NOT_ALLOWED;
        }
        $message = $e->getMessage();
        if (str_contains($message, 'is blocked for')) {
            return $privateNetwork;
        }
        foreach ($byStatus as $status => $code) {
            if (preg_match('/\b' . str_replace('x', '\d', (string) $status) . '\b/', $message) === 1) {
                return $code;
            }
        }

        return $default;
    }

    /**
     * Code HTTP de la réponse en erreur : celui de la réponse elle-même (Symfony, Guzzle), sinon lu
     * dans le message du client (« HTTP 403 returned for », « resulted in a `403 Forbidden` »), jamais
     * un nombre pris au hasard dans l'adresse (« limit=500 »). Zéro sans réponse.
     */
    public static function statusOf(\Throwable $e): int
    {
        if (method_exists($e, 'getResponse')) {
            try {
                $response = $e->getResponse();
                if (is_object($response) && method_exists($response, 'getStatusCode')) {
                    return (int) $response->getStatusCode();
                }
            } catch (\Throwable) {
                // Réponse illisible : le message est lu ci-dessous.
            }
        }
        if (
            preg_match('/HTTP\/?[\d.]* (\d{3}) returned|resulted in a `(\d{3})/', $e->getMessage(), $m) === 1
        ) {
            return (int) ($m[1] !== '' ? $m[1] : $m[2]);
        }

        return 0;
    }

    /**
     * Échec dû au certificat TLS du serveur (non reconnu, autre nom, expiré).
     */
    public static function isCertificateError(\Throwable $e): bool
    {
        return preg_match('/certificate|SSL|TLS|self[- ]signed|issuer/i', $e->getMessage()) === 1;
    }

    /**
     * Refus, avant toute résolution DNS ou connexion, d'une adresse que GLPI n'autorise pas
     * (adresse complète, paramètres de requête compris).
     *
     * @param array<string, scalar> $query
     * @throws UrlNotAllowedException
     */
    public static function assertAllowedByGlpi(string $url, array $query = []): void
    {
        $full = $query === []
            ? $url
            : $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        if (!self::isAllowedByGlpi($url) || !self::isAllowedByGlpi($full)) {
            throw new UrlNotAllowedException();
        }
    }

    /**
     * @param array<string, scalar> $query
     * @param array<string, string> $headers
     * @param class-string<\CommonGLPI> $context GLPI 12 : classe qu'un administrateur peut ajouter à
     *        GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS pour autoriser un réseau privé.
     * @param string|null $caFile Fichier PEM des autorités acceptées (null : celles du système).
     * @param int $maxBytes Taille maximale de la réponse (0 : sans limite) ; au-delà, le téléchargement est
     *        interrompu. La réponse est alors demandée sans compression et sa durée totale est bornée.
     * @param ClientIdentity|null $identity Certificat client et clé privée (TLS mutuel).
     * @return string Corps de la réponse.
     * @throws UrlNotAllowedException Adresse refusée par GLPI 11, avant tout accès réseau.
     * @throws \Throwable En cas d'échec de transport ou de réponse hors 2xx.
     */
    public static function get(
        string $url,
        array $query,
        array $headers,
        string $context,
        int $timeout = 15,
        ?string $caFile = null,
        int $maxBytes = 0,
        #[\SensitiveParameter]
        ?ClientIdentity $identity = null
    ): string {
        if ($maxBytes > 0) {
            $headers['Accept-Encoding'] = 'identity';
        }
        self::assertAllowedByGlpi($url, $query);
        if (class_exists(\Glpi\Toolbox\HttpClient::class)) {
            return (new \Glpi\Toolbox\HttpClient($context))->get($url, [
                'query'         => $query,
                'headers'       => $headers,
                'timeout'       => $timeout,
                'max_redirects' => 0,
            ] + ($caFile !== null ? ['cafile' => $caFile] : []) + ($maxBytes > 0 ? [
                'max_duration' => $timeout,
                'on_progress'  => static fn (int $now, int $size) => self::assertSize(max($now, $size), $maxBytes),
            ] : []) + ($identity !== null ? ['extra' => ['curl' => $identity->curlOptions()]] : []))->getContent();
        }

        $response = \Toolbox::getGuzzleClient()->request('GET', $url, [
            'query'           => $query,
            'headers'         => $headers,
            'timeout'         => $timeout,
            'allow_redirects' => false,
            'http_errors'     => true,
        ] + ($caFile !== null ? ['verify' => $caFile] : []) + ($maxBytes > 0 ? [
            'decode_content' => false,
            'progress'       => static fn ($size, $now) => self::assertSize((int) max($now, $size), $maxBytes),
        ] : []) + ($identity !== null ? ['curl' => $identity->curlOptions()] : []));
        // Redirection non suivie : même refus qu'en GLPI 12 (RedirectionException).
        if ($response->getStatusCode() >= 300) {
            throw new \RuntimeException(
                sprintf('HTTP %d returned (redirect not followed)', $response->getStatusCode())
            );
        }

        return (string) $response->getBody();
    }

    /**
     * @throws ResponseTooLargeException
     */
    private static function assertSize(int $bytes, int $maxBytes): void
    {
        if ($bytes > $maxBytes) {
            throw new ResponseTooLargeException();
        }
    }

    /**
     * Téléchargement interrompu parce que la réponse dépasse la taille acceptée.
     */
    public static function isTooLarge(\Throwable $e): bool
    {
        return str_contains($e->getMessage(), ResponseTooLargeException::MESSAGE)
            || ($e->getPrevious() !== null && self::isTooLarge($e->getPrevious()));
    }

    /**
     * En-tête d'une réponse en erreur portée par l'exception du client HTTP (Symfony en GLPI 12,
     * Guzzle en GLPI 11), par exemple le défi « WWW-Authenticate » d'un 401 ; vide sans réponse.
     */
    public static function errorHeader(\Throwable $e, string $name): string
    {
        try {
            $response = method_exists($e, 'getResponse') ? $e->getResponse() : null;
            if (!is_object($response)) {
                return '';
            }
            if (method_exists($response, 'getHeaderLine')) {
                return (string) $response->getHeaderLine($name);
            }
            if (method_exists($response, 'getHeaders')) {
                foreach ($response->getHeaders(false) as $header => $values) {
                    if (strcasecmp((string) $header, $name) === 0) {
                        return (string) (is_array($values) ? ($values[0] ?? '') : $values);
                    }
                }
            }
        } catch (\Throwable) {
            // Réponse illisible : pas d'en-tête.
        }

        return '';
    }

    /**
     * Requête GET sans clé d'API, qui renvoie la réponse entière (composant commun « Version du
     * plugin », PluginVersion, #121). Un code HTTP (2xx à 5xx) est renvoyé tel quel, jamais levé en exception ; un
     * échec réseau (nom inconnu, connexion refusée, délai dépassé) lève une exception.
     *
     * @param array<string, string> $headers
     * @return array{status: int, body: string, headers: array<string, string>} en-têtes en minuscules
     */
    public static function response(string $url, array $headers = [], int $timeout = 10): array
    {
        self::assertAllowedByGlpi($url);
        $timeout = max(1, $timeout);

        return class_exists(\Glpi\Toolbox\HttpClient::class)
            ? self::responseWithGlpi12($url, $headers, $timeout)
            : self::responseWithGlpi11($url, $headers, $timeout);
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string, headers: array<string, string>}
     */
    private static function responseWithGlpi12(string $url, array $headers, int $timeout): array
    {
        // Vérifié ici (et non seulement dans response()) : l'analyse face au cœur GLPI 11 sait
        // alors que la classe, propre à GLPI 12, existe dans la suite de la méthode.
        if (!class_exists(\Glpi\Toolbox\HttpClient::class)) {
            return self::responseWithGlpi11($url, $headers, $timeout);
        }
        $options = [
            'headers'       => $headers,
            'timeout'       => $timeout,
            'max_duration'  => $timeout,
            'max_redirects' => 0,
        ];
        try {
            $response = (new \Glpi\Toolbox\HttpClient(\GlpiPlugin\Dockerinventory\Menu::class))
                ->request('GET', $url, $options);
        } catch (\Throwable $e) {
            // Le client du cœur lève une exception pour toute réponse 3xx, 4xx ou 5xx, qui porte la
            // réponse (HttpExceptionInterface de Symfony) ; sans réponse, c'est un échec réseau.
            $response = method_exists($e, 'getResponse') ? $e->getResponse() : null;
            if (!is_object($response) || !method_exists($response, 'getStatusCode')) {
                throw $e;
            }
        }
        $flat = [];
        foreach ($response->getHeaders(false) as $name => $values) {
            $flat[strtolower((string) $name)] = (string) ($values[0] ?? '');
        }

        return [
            'status'  => (int) $response->getStatusCode(),
            'body'    => (string) $response->getContent(false),
            'headers' => $flat,
        ];
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string, headers: array<string, string>}
     */
    private static function responseWithGlpi11(string $url, array $headers, int $timeout): array
    {
        $response = \Toolbox::getGuzzleClient(['timeout' => $timeout, 'connect_timeout' => $timeout])
            ->request('GET', $url, [
                'headers'         => $headers,
                'timeout'         => $timeout,
                'allow_redirects' => false,
                'http_errors'     => false,
            ]);
        $flat = [];
        foreach ($response->getHeaders() as $name => $values) {
            $flat[strtolower((string) $name)] = (string) ($values[0] ?? '');
        }

        return [
            'status'  => $response->getStatusCode(),
            'body'    => (string) $response->getBody(),
            'headers' => $flat,
        ];
    }
}

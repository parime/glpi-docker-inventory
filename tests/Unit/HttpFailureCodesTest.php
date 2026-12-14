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

namespace GlpiPlugin\Dockerinventory\Tests\Unit;

use GlpiPlugin\Dockerinventory\Compat\Http;
use GlpiPlugin\Dockerinventory\Compat\UrlNotAllowedException;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Registry\RegistryException;
use GlpiPlugin\Dockerinventory\Traefik\TraefikException;
use GlpiPlugin\Dockerinventory\Wud\WudException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Code stable d'un échec d'appel (Http::failureCode(), trait HttpFailureCodes) : refus de la liste
 * de GLPI 11, réseau privé refusé par GLPI 12, code HTTP lu dans le message du client, sinon code
 * par défaut. Le message d'origine (adresse, clé fictive) n'est jamais repris. Messages fictifs.
 */
final class HttpFailureCodesTest extends TestCase
{
    private const MAP = [401 => 'refus', 404 => 'absent', '5xx' => 'serveur'];

    public function testAllowlistRefusalComesFirst(): void
    {
        $refusal = new UrlNotAllowedException();
        $this->assertSame(Http::URL_NOT_ALLOWED, Http::failureCode($refusal, 'prive', self::MAP, 'injoignable'));
    }

    public function testPrivateNetworkRefusalComesBeforeAnyStatus(): void
    {
        $e = new \RuntimeException('Host "10.0.0.1" is blocked for context (HTTP 401)');
        $this->assertSame('prive', Http::failureCode($e, 'prive', self::MAP, 'injoignable'));
    }

    public function testStatusIsReadInMapOrderAndAsAWholeNumber(): void
    {
        $code = static fn (string $message): string
            => Http::failureCode(new \RuntimeException($message), 'prive', self::MAP, 'injoignable');

        $this->assertSame('refus', $code('HTTP 401 returned for "https://api.example.test"'));
        $this->assertSame('absent', $code('HTTP 404 returned for "https://api.example.test/?limit=500"'));
        $this->assertSame('serveur', $code('Server error: `GET https://api.example.test` resulted in a `502`'));
        $this->assertSame('serveur', $code('HTTP 599 returned'));
        // Nombre plus long ou code absent de la liste : code par défaut.
        $this->assertSame('injoignable', $code('HTTP 4011 returned'));
        $this->assertSame('injoignable', $code('HTTP 403 returned'));
        $this->assertSame('injoignable', $code('Could not resolve host: api.example.test'));
        $empty = Http::failureCode(new \RuntimeException('HTTP 401'), 'prive', [], 'injoignable');
        $this->assertSame('injoignable', $empty);
    }

    /**
     * @return iterable<string, array{\Closure(\Throwable): \RuntimeException, string, string}>
     */
    public static function sourceCodes(): iterable
    {
        $portainer = PortainerException::fromThrowable(...);
        $wud = WudException::fromThrowable(...);
        $traefik = TraefikException::fromThrowable(...);
        $registry = RegistryException::fromThrowable(...);
        $lifecycle = LifecycleException::fromThrowable(...);

        yield 'Portainer 401' => [$portainer, 'HTTP 401', PortainerException::UNAUTHORIZED];
        yield 'Portainer 403' => [$portainer, 'HTTP 403', PortainerException::FORBIDDEN];
        yield 'Portainer 404' => [$portainer, 'HTTP 404', PortainerException::NOT_FOUND];
        yield 'Portainer 503 hors Swarm' => [$portainer, 'HTTP 503', PortainerException::NOT_SWARM];
        // Portainer : seul 503 a un sens (nœud hors Swarm), les autres erreurs serveur restent injoignables.
        yield 'Portainer 500' => [$portainer, 'HTTP 500', PortainerException::UNREACHABLE];
        yield 'WUD 502' => [$wud, 'HTTP 502', WudException::SERVER_ERROR];
        yield 'WUD 403' => [$wud, 'HTTP 403', WudException::FORBIDDEN];
        yield 'Traefik 401' => [$traefik, 'HTTP 401', TraefikException::UNAUTHORIZED];
        yield 'Traefik 500' => [$traefik, 'HTTP 500', TraefikException::SERVER_ERROR];
        yield 'Registre 429' => [$registry, 'HTTP 429', RegistryException::RATE_LIMITED];
        yield 'Registre 404' => [$registry, 'HTTP 404', RegistryException::NOT_FOUND];
        yield 'Cycle de vie 429' => [$lifecycle, 'HTTP 429', LifecycleException::RATE_LIMITED];
        yield 'Cycle de vie 503' => [$lifecycle, 'HTTP 503', LifecycleException::SERVER_ERROR];
        // Cycle de vie : pas de code propre pour 401, le refus reste « injoignable ».
        yield 'Cycle de vie 401' => [$lifecycle, 'HTTP 401', LifecycleException::UNREACHABLE];
    }

    /**
     * @param \Closure(\Throwable): \RuntimeException $fromThrowable
     */
    #[DataProvider('sourceCodes')]
    public function testEverySourceKeepsItsOwnCodes(\Closure $fromThrowable, string $message, string $expected): void
    {
        $this->assertSame($expected, $fromThrowable(new \RuntimeException($message))->getMessage());
    }

    public function testPrivateNetworkAndOriginalTextAreNeverLeaked(): void
    {
        $blocked = new \RuntimeException('Host "registry.example.test" is blocked for "cle-fictive-123"');
        $sources = [
            PortainerException::class => PortainerException::fromThrowable($blocked),
            WudException::class       => WudException::fromThrowable($blocked),
            TraefikException::class   => TraefikException::fromThrowable($blocked),
            RegistryException::class  => RegistryException::fromThrowable($blocked),
            LifecycleException::class => LifecycleException::fromThrowable($blocked),
        ];
        foreach ($sources as $class => $exception) {
            $this->assertInstanceOf($class, $exception);
            $this->assertSame(constant($class . '::PRIVATE_NETWORK'), $exception->getMessage());
            $this->assertStringNotContainsString('cle-fictive', $exception->getMessage());
        }
    }
}

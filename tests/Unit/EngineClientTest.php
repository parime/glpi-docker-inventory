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

use GlpiPlugin\Dockerinventory\Compat\ClientIdentity;
use GlpiPlugin\Dockerinventory\Docker\EngineClient;
use GlpiPlugin\Dockerinventory\Docker\EngineException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Tests\DockerFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Moteur Docker joint directement (#79), sans réseau.
 */
final class EngineClientTest extends TestCase
{
    public function testStandaloneHostIsOneEndpointReadWithoutSwarmCalls(): void
    {
        $calls = [];
        $client = DockerFixture::client(DockerFixture::HOST, [], $calls);
        $endpoints = $client->endpoints();
        $this->assertCount(1, $endpoints);
        $this->assertSame(EngineClient::ENDPOINT_ID, $endpoints[0]['Id']);
        $this->assertSame('Docker fictif', $endpoints[0]['Name']);
        $this->assertSame([], $client->stacks());
        $this->assertArrayNotHasKey('ID', $client->info(1));
        $this->assertNotSame([], $client->containers(1));
        $this->assertNotSame([], $client->images(1));
        try {
            $client->services(1);
            $this->fail('Un hôte seul n’a pas de service Swarm.');
        } catch (EngineException $e) {
            $this->assertSame(EngineException::NOT_SWARM, $e->getMessage());
        }
        $this->assertSame(['/info', '/version', '/containers/json', '/images/json'], $calls);
        $this->assertFalse($client->isSwarmWorker());
        $this->expectExceptionMessage(EngineException::NOT_FOUND);
        $client->stackFile(1);
    }

    public function testSwarmManagerAndWorker(): void
    {
        $manager = DockerFixture::client(DockerFixture::SWARM);
        $this->assertTrue($manager->isSwarmManager());
        $this->assertNotSame([], $manager->services(1));
        $this->assertNotSame([], $manager->nodes(1));

        $worker = DockerFixture::client(DockerFixture::HOST, ['Swarm' => ['LocalNodeState' => 'active']]);
        $this->assertTrue($worker->isSwarmWorker());
        $this->assertSame(['product' => 'Docker', 'version' => '27.3.1', 'api' => '1.47'], $worker->version());
    }

    public function testPodmanIsNamedAndItsPodContainersAreIgnored(): void
    {
        $app = ['Id' => '18b839ff3991', 'Names' => ['/pod1-app'], 'Image' => 'docker.io/library/busybox:1.36'];
        $podman = DockerFixture::client(DockerFixture::HOST, ['ID' => uniqid(), 'ServerVersion' => '6.2.1'], replies: [
            '/version'         => DockerFixture::PODMAN_VERSION,
            '/containers/json' => [DockerFixture::PODMAN_INFRA, $app],
        ]);
        $this->assertSame('Podman 6.2.1', $podman->info(1)['ServerVersion']);
        $this->assertArrayNotHasKey('ID', $podman->info(1));
        $this->assertSame('Podman', $podman->version()['product']);
        $this->assertSame([$app], $podman->containers(1));
    }

    public function testRefusedVersionDoesNotStopTheRead(): void
    {
        $this->assertSame(
            '27.3.1',
            DockerFixture::client(info: ['ServerVersion' => '27.3.1'], refused: ['/version'])->info(1)['ServerVersion']
        );
    }

    public function testPortainerRecognizesPodmanTheSameWay(): void
    {
        $info = ['ID' => uniqid(), 'Name' => 'hote', 'ServerVersion' => '6.2.1'];
        $version = DockerFixture::PODMAN_VERSION;
        $portainer = static function (?array $version) use ($info): PortainerClient {
            return new PortainerClient('https://portainer.exemple.test', 'cle-' . 'fictive', static function (
                string $url
            ) use (
                $info,
                $version
            ): string {
                if (str_ends_with($url, '/api/endpoints/7/docker/version')) {
                    return (string) json_encode($version ?? throw new \RuntimeException('HTTP 404 returned.'));
                }

                return (string) json_encode($info);
            });
        };

        $podman = $portainer($version)->info(7);
        $this->assertSame('Podman 6.2.1', $podman['ServerVersion']);
        $this->assertArrayNotHasKey('ID', $podman);
        $this->assertSame($info, $portainer(DockerFixture::VERSION)->info(7));

        // Podman répond 404 à /services : un hôte autonome. Un Docker qui répond 404 reste en erreur.
        foreach ([[DockerFixture::PODMAN_VERSION, 'not_swarm'], [DockerFixture::VERSION, 'not_found']] as $case) {
            $client = new PortainerClient('https://portainer.exemple.test', 'cle-' . 'fictive', static function (
                string $url
            ) use ($case): string {
                return str_ends_with($url, '/version')
                    ? (string) json_encode($case[0])
                    : throw new \RuntimeException('HTTP 404 returned.');
            });
            try {
                $client->services(7);
                $this->fail('Aucun service Swarm à lire.');
            } catch (PortainerException $e) {
                $this->assertSame($case[1], $e->getMessage());
            }
        }

        $unreadable = $portainer(null);
        $this->assertSame($info, $unreadable->info(7));
        $this->assertSame(PortainerException::NOT_FOUND, $unreadable->versionFailure(7)?->getMessage());
        $this->assertNull($unreadable->versionFailure(8));
    }

    #[DataProvider('failures')]
    public function testFailuresGiveStableCodes(string $message, string $code): void
    {
        $client = new EngineClient(
            'https://docker.exemple.test:2376',
            'x',
            null,
            null,
            static fn (): string => throw new \RuntimeException($message)
        );
        $this->expectException(EngineException::class);
        $this->expectExceptionMessageMatches('/^' . $code . '$/');
        $client->endpoints();
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function failures(): iterable
    {
        $curl = 'cURL error 56: OpenSSL SSL_read: tlsv13 alert certificate required';
        yield 'certificat client absent' => [$curl, EngineException::CERTIFICATE];
        yield '403' => ['HTTP 403 returned for "https://x/info".', EngineException::FORBIDDEN];
        yield '401' => ['HTTP 401 returned for "https://x/info".', EngineException::UNAUTHORIZED];
        yield 'conteneur sans cgroup' => ['HTTP 409 returned for "https://x/stats".', EngineException::NOT_FOUND];
        yield 'réseau' => ['Connection refused', EngineException::UNREACHABLE];
        yield 'réseau privé' => ['IP "192.0.2.1" is blocked for "https://x".', EngineException::PRIVATE_NETWORK];
    }

    #[DataProvider('unexpectedBodies')]
    public function testOtherServerIsRecognized(string $body): void
    {
        $client = new EngineClient('https://x.exemple.test', 'x', null, null, static fn (): string => $body);
        $this->expectExceptionMessage(EngineException::UNEXPECTED);
        $client->info(1);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unexpectedBodies(): iterable
    {
        yield 'page' => ['<html>'];
        yield 'liste' => ['[{"a": 1}]'];
        yield 'autre API' => ['{"version": "3"}'];
    }

    public function testIdentityReadsPemTexts(): void
    {
        ['certificate' => $certificate, 'key' => $key] = DockerFixture::identity();
        $both = "sujet = glpi\r\n" . str_replace("\n", "\r\n", $certificate . "\n" . $key);
        $this->assertTrue(ClientIdentity::hasPrivateKey($both));
        $this->assertFalse(ClientIdentity::hasPrivateKey($certificate));
        $this->assertSame($certificate, ClientIdentity::certificatesOf($both));
        $this->assertSame('', ClientIdentity::certificatesOf('texte'));
        $this->assertSame($key, ClientIdentity::privateKeyOf($both));
        $this->assertNull(ClientIdentity::privateKeyOf($certificate));
        $this->assertNull(ClientIdentity::privateKeyOf(DockerFixture::identity('phrase')['key']));
        $this->assertTrue(ClientIdentity::matches($certificate, $key));
        $this->assertFalse(ClientIdentity::matches($certificate, DockerFixture::identity()['key']));
        $this->assertSame(
            [CURLOPT_SSLCERT_BLOB => $certificate, CURLOPT_SSLKEY_BLOB => $key],
            (new ClientIdentity($certificate, $key))->curlOptions()
        );
    }
}

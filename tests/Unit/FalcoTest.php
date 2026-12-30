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

use GlpiPlugin\Dockerinventory\Falco\FalcoClient;
use GlpiPlugin\Dockerinventory\Falco\FalcoException;
use GlpiPlugin\Dockerinventory\Falco\FalcoLinker;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\Tests\FalcoFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Alertes d'exécution (#202) : client de Falcosidekick-UI, champs gardés, regroupement et rattachement.
 *
 * @phpstan-import-type LinkService from FalcoLinker
 */
final class FalcoTest extends TestCase
{
    private const NOW = 1767261600;

    public function testClientReadsOnlyTheDocumentedPathsWithBasicAuthentication(): void
    {
        $events = FalcoFixture::dated(FalcoFixture::load()['events'], self::NOW);
        $now = self::NOW;
        $status = 0;
        $calls = [];
        $password = 'mot-de-passe-' . 'fictif';
        $client = FalcoFixture::client($events, $now, $status, $calls, 'lecteur', $password);
        $this->assertSame('v2.3.1', $client->version());
        $result = $client->events(86400, FalcoMapper::names(FalcoMapper::WARNING), 1, 2);
        $this->assertSame([2, 5], [count($result['events']), $result['total']]);
        $this->assertCount(1, $client->events(86400, FalcoMapper::names(FalcoMapper::WARNING), 3, 2)['events']);

        $this->assertSame(['/api/v1/version', '/api/v1/events/search'], array_unique(array_column($calls, 0)));
        $this->assertSame(
            ['since' => '86400s', 'priority' => 'Emergency,Alert,Critical,Error,Warning', 'limit' => 2, 'page' => 1],
            $calls[1][1]
        );
        $this->assertSame('Basic ' . base64_encode('lecteur:' . $password), $calls[1][2]['Authorization']);
        $anonymous = [];
        FalcoFixture::client($events, $now, $status, $anonymous)->version();
        $this->assertArrayNotHasKey('Authorization', $anonymous[0][2]);
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function answers(): iterable
    {
        yield 'liste (code)' => ['{"results":[{"rule":"a"},"x"],"statistics":{"all":1}}', 1];
        yield 'table indexée (swagger.yaml)' => ['{"results":{"0":{"rule":"a"}},"statistics":{"all":1}}', 1];
        yield 'rien' => ['{"statistics":{"all":0}}', 0];
        yield 'résultat nul' => ['{"results":null,"statistics":{"all":0}}', 0];
        yield 'octets invalides' => ["{\"results\":[{\"rule\":\"a\xff\"}],\"statistics\":{\"all\":1}}", 1];
    }

    #[DataProvider('answers')]
    public function testClientAcceptsBothDocumentedShapes(string $body, int $count): void
    {
        $client = new FalcoClient('https://falco.exemple.test', '', '', static fn (): string => $body);
        $this->assertCount($count, $client->events(60, ['Alert'])['events']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function failures(): iterable
    {
        yield '401' => ['HTTP 401 returned', FalcoException::UNAUTHORIZED];
        yield '403' => ['HTTP 403 returned', FalcoException::FORBIDDEN];
        yield '404' => ['HTTP 404 returned', FalcoException::NOT_FOUND];
        yield '400' => ['HTTP 400 returned', FalcoException::SERVER_ERROR];
        yield '503' => ['HTTP 503 returned', FalcoException::SERVER_ERROR];
        yield 'réseau privé' => ['Host is blocked for', FalcoException::PRIVATE_NETWORK];
        yield 'injoignable' => ['Connection refused', FalcoException::UNREACHABLE];
    }

    #[DataProvider('failures')]
    public function testFailuresBecomeStableCodes(string $message, string $code): void
    {
        $client = new FalcoClient(
            'https://falco.exemple.test',
            '',
            '',
            static fn (): string => throw new \RuntimeException($message)
        );
        $this->expectExceptionMessage($code);
        $client->version();
    }

    public function testUnexpectedAnswersAreRefused(): void
    {
        foreach (['<html></html>', '[]', '{"results":[]}', '{"results":"x","statistics":{"all":1}}', '12'] as $body) {
            $client = new FalcoClient('https://falco.exemple.test', '', '', static fn (): string => $body);
            try {
                $client->events(60, ['Alert']);
                $this->fail('Réponse acceptée : ' . $body);
            } catch (FalcoException $e) {
                $this->assertSame(FalcoException::UNEXPECTED, $e->getMessage());
            }
        }
    }

    public function testPriorities(): void
    {
        $this->assertSame(0, FalcoMapper::rank('Emergency'));
        $this->assertSame(2, FalcoMapper::rank(' CRITICAL '));
        $this->assertSame(6, FalcoMapper::rank('Info'));
        $this->assertSame(6, FalcoMapper::rank('informational'));
        $this->assertNull(FalcoMapper::rank('grave'));
        $this->assertNull(FalcoMapper::rank(3));
        $this->assertSame(['Emergency', 'Alert', 'Critical'], FalcoMapper::names(FalcoMapper::CRITICAL));
        $this->assertContains('Info', FalcoMapper::names(FalcoMapper::LOWEST));
    }

    public function testAlertsAreGroupedOnceWithoutTextNorCommandLine(): void
    {
        $events = FalcoFixture::dated(FalcoFixture::load()['events'], self::NOW);
        $seen = [];
        $batch = FalcoMapper::group([...$events, $events[0]], $seen, FalcoMapper::WARNING, self::NOW);
        $this->assertSame([5, 0], [$batch['new'], $batch['unreadable']]);
        $this->assertCount(6, $batch['times']);
        $alerts = array_values($batch['alerts']);
        $this->assertCount(4, $alerts);
        $shell = $alerts[0];
        $this->assertSame(
            [2, self::NOW - 900, self::NOW - 300, 'sh', '3ad7b26ded6d'],
            [$shell['occurrences'], $shell['first'], $shell['last'], $shell['process'], $shell['container_uid']]
        );
        $this->assertSame('container, shell, mitre_execution, T1059', $shell['tags']);
        $this->assertStringNotContainsString('mot-de-passe', (string) json_encode($batch));
        // Processus de l'hôte : ni conteneur ni image.
        $host = $alerts[2];
        $this->assertSame(['', '', ''], [$host['container_uid'], $host['container_name'], $host['image']]);

        // Même lot relu : rien de nouveau.
        $again = FalcoMapper::group($events, $seen, FalcoMapper::WARNING, self::NOW);
        $this->assertSame([0, []], [$again['new'], $again['alerts']]);
    }

    public function testStrangeEventsAreIgnoredOrBounded(): void
    {
        $seen = [];
        $base = ['time' => '2026-01-01T10:00:00Z', 'rule' => 'R', 'priority' => 'Alert'];
        $batch = FalcoMapper::group([
            [],
            ['time' => 'hier peut-être'] + $base,
            ['priority' => ['Alert']] + $base,
            ['rule' => " \u{0}\u{202e} "] + $base,
            // Horloge en avance, sans uuid, champs de types inattendus.
            ['time' => '2030-01-01T00:00:00Z', 'rule' => str_repeat('é', 400), 'tags' => 'x', 'uuid' => 'abc',
                'output_fields' => ['container.id' => ['a'], 'container.name' => '/api', 'proc.name' => "a\nb",
                    'k8s.ns.name' => '<NA>', 'user.name' => 1000]] + $base,
        ], $seen, FalcoMapper::LOWEST, self::NOW);
        $this->assertSame([1, 4], [$batch['new'], $batch['unreadable']]);
        $alert = array_values($batch['alerts'])[0];
        $this->assertSame(255, mb_strlen($alert['rule']));
        $this->assertSame(self::NOW, $alert['last']);
        $this->assertSame(
            ['', 'api', 'a b', '', '1000', ''],
            [$alert['container_uid'], $alert['container_name'], $alert['process'], $alert['namespace'],
                $alert['user_name'], $alert['tags']]
        );
        $this->assertSame(64, strlen((string) array_key_first($seen)));
    }

    /**
     * @param array<string, mixed> $values
     * @return LinkService
     */
    private static function service(int $id, array $values): array
    {
        /** @var LinkService */
        return $values + [
            'id' => $id, 'name' => 's' . $id, 'kind' => '', 'stack_name' => '', 'service_uid' => 'svc' . $id,
            'image' => '', 'container_uids' => [], 'container_names' => [],
        ];
    }

    /**
     * @return array<int, LinkService>
     */
    private static function services(): array
    {
        $pod = static fn (int $id, string $kind, string $name, string $container, string $image): array
            => self::service($id, [
                'name' => $name, 'stack_name' => 'boutique', 'image' => $image, 'container_names' => [$container],
                'service_uid' => 'k8s/' . $kind . '/boutique/' . $name . '/' . $container,
            ]);

        return [
            1 => self::service(1, ['image' => 'r.test/web', 'container_names' => ['boutique-web-1'],
                'container_uids' => [str_repeat('ab', 32)]]),
            2 => self::service(2, ['image' => 'r.test/web', 'container_names' => ['boutique-web-1'],
                'container_uids' => [str_repeat('cd', 32)]]),
            3 => self::service(3, ['name' => 'pile_file', 'image' => 'r.test/file']),
            4 => $pod(4, 'deployment', 'api', 'api', 'r.test/api'),
            5 => $pod(5, 'deployment', 'api', 'journal', 'r.test/journal'),
            6 => $pod(6, 'statefulset', 'base', 'db', 'postgres'),
            7 => $pod(7, 'daemonset', 'sonde', 'sonde', 'r.test/sonde'),
            8 => $pod(8, 'cronjob', 'purge', 'purge', 'r.test/purge'),
            9 => $pod(9, 'deployment', 'api-admin', 'api', 'r.test/api'),
        ];
    }

    /**
     * @return iterable<string, array{array<string, string>, int, string}>
     */
    public static function origins(): iterable
    {
        $pod = static fn (string $pod, string $container = '', string $image = '', string $ns = 'boutique'): array
            => ['namespace' => $ns, 'pod' => $pod, 'container_name' => $container, 'image' => $image];
        yield 'identifiant abrégé' => [['container_uid' => 'cdcdcdcdcdcd', 'image' => 'autre'], 2, 'container'];
        yield 'identifiant trop court' => [['container_uid' => 'cdcd'], 0, ''];
        yield 'même nom sur deux hôtes' => [['container_name' => 'boutique-web-1'], 0, ''];
        yield 'nom connu, autre image' => [['container_name' => 'boutique-web-1', 'image' => 'r.test/autre'], 0, ''];
        yield 'tâche Swarm' => [
            ['container_name' => 'pile_file.1.k3j9x2m4p7q8', 'image' => 'r.test/file'], 3, 'task',
        ];
        yield 'image, un seul service' => [['container_name' => 'inconnu', 'image' => 'r.test/file'], 3, 'image'];
        yield 'image, deux services' => [['image' => 'r.test/web'], 0, ''];
        yield 'hôte' => [[], 0, ''];
        yield 'deployment, conteneur' => [$pod('api-7d9f8c6b5-x2x4z', 'journal'), 5, 'pod'];
        yield 'deployment, image' => [$pod('api-7d9f8c6b5-x2x4z', '', 'r.test/api'), 4, 'pod'];
        yield 'deployment, ambigu' => [$pod('api-7d9f8c6b5-x2x4z'), 0, ''];
        yield 'autre deployment au nom proche' => [$pod('api-admin-7d9f8c6b5-x2x4z', 'api', 'r.test/api'), 9, 'pod'];
        yield 'statefulset' => [$pod('base-0', 'db'), 6, 'pod'];
        yield 'daemonset, conteneur ajouté' => [$pod('sonde-abcde', 'istio-proxy', 'r.test/istio'), 7, 'pod'];
        yield 'cronjob' => [$pod('purge-29312345-abcde', 'purge'), 8, 'pod'];
        yield 'pod inconnu, image du namespace' => [$pod('autre', '', 'postgres'), 6, 'image'];
        yield 'autre namespace' => [$pod('base-0', 'db', 'postgres', 'autre'), 0, ''];
        yield 'image Docker hors du namespace' => [$pod('x', '', 'r.test/file'), 0, ''];
    }

    /**
     * @param array<string, string> $origin
     */
    #[DataProvider('origins')]
    public function testLinksToTheRightServiceOrToNone(array $origin, int $id, string $method): void
    {
        /** @var array{container_uid: string, container_name: string, image: string, namespace: string, pod: string} */
        $complete = $origin + [
            'container_uid' => '', 'container_name' => '', 'image' => '', 'namespace' => '', 'pod' => '',
        ];
        $this->assertSame(['id' => $id, 'method' => $method], FalcoLinker::match($complete, self::services()));
    }
}

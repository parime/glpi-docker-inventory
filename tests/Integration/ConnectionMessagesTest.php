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

namespace GlpiPlugin\Dockerinventory\Tests\Integration;

use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Harbor\HarborClient;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesClient;
use GlpiPlugin\Dockerinventory\Kubernetes\KubernetesException;
use GlpiPlugin\Dockerinventory\Portainer\PortainerClient;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Registry\RegistryClient;
use GlpiPlugin\Dockerinventory\Traefik\TraefikClient;
use GlpiPlugin\Dockerinventory\Traefik\TraefikException;
use GlpiPlugin\Dockerinventory\Traefik\TraefikMapper;
use GlpiPlugin\Dockerinventory\Wud\WudClient;
use GlpiPlugin\Dockerinventory\Wud\WudException;
use PHPUnit\Framework\TestCase;

/**
 * Comptes rendus des lectures (messages affichés après « Importer maintenant » et journal des
 * tâches automatiques), clients de chaque type de source, « Tester la connexion » WUD et Traefik
 * avec un transport simulé, et contrôle des certificats d'autorité collés dans le formulaire.
 * Aucun appel réseau, aucune écriture en base. Assertions sur les nombres, les codes et les
 * libellés lus par les fonctions du plugin, jamais sur un texte traduit écrit ici.
 */
final class ConnectionMessagesTest extends TestCase
{
    private static function connection(string $type, string $url = 'https://source.exemple.test'): Connection
    {
        $connection = new Connection();
        $connection->fields = ['id' => 0, 'type' => $type, 'url' => $url, 'username' => '', 'api_key' => ''];

        return $connection;
    }

    public function testHarborMessageGivesTheFirstErrorLabel(): void
    {
        $message = Connection::harborMessage([
            'status' => Connection::STATUS_ERROR,
            'errors' => [['endpoint' => '', 'code' => PortainerException::UNREACHABLE]],
        ]);

        $this->assertStringContainsString(Connection::errorLabels()[PortainerException::UNREACHABLE], $message);
    }

    public function testHarborMessageCountsAndTickets(): void
    {
        $report = [
            'status'       => Connection::STATUS_OK,
            'projects'     => 3,
            'repositories' => 11,
            'artifacts'    => 47,
            'scanned'      => 29,
            'retired'      => 5,
        ];
        $withoutTickets = Connection::harborMessage($report);
        foreach (['3', '11', '47', '29', '5'] as $count) {
            $this->assertStringContainsString($count, $withoutTickets);
        }
        $this->assertStringContainsString(Connection::statusLabel(Connection::STATUS_OK), $withoutTickets);

        $withTickets = Connection::harborMessage($report + ['tickets' => ['created' => 61, 'followups' => 73]]);
        $this->assertStringStartsWith($withoutTickets . ' ', $withTickets);
        $this->assertStringContainsString('61', $withTickets);
        $this->assertStringContainsString('73', $withTickets);
    }

    public function testKubernetesMessageAddsWarningsAndPartialErrors(): void
    {
        $report = [
            'status'     => Connection::STATUS_PARTIAL,
            'namespaces' => 4,
            'stacks'     => 9,
            'services'   => 17,
            'retired'    => 2,
            'nodes'      => 3,
            'errors'     => [
                ['endpoint' => 'cronjobs', 'code' => KubernetesException::FORBIDDEN],
                ['endpoint' => '', 'code' => 'code_inconnu'],
            ],
        ];
        $message = Connection::kubernetesMessage($report);

        $this->assertStringContainsString(Connection::statusLabel(Connection::STATUS_PARTIAL), $message);
        $this->assertStringContainsString(
            'cronjobs : ' . Connection::errorLabels()[KubernetesException::FORBIDDEN],
            $message
        );
        // Code inconnu : affiché tel quel, jamais perdu.
        $this->assertStringEndsWith(' code_inconnu', $message);
        foreach (['4', '9', '17', '2', '3'] as $count) {
            $this->assertStringContainsString($count, $message);
        }
    }

    public function testErrorsMessageOnlyForPartialReads(): void
    {
        $errors = [['endpoint' => 'prod', 'code' => PortainerException::FORBIDDEN]];

        $this->assertSame('', Connection::errorsMessage(['status' => Connection::STATUS_OK, 'errors' => $errors]));
        $this->assertSame('', Connection::errorsMessage(['status' => Connection::STATUS_ERROR, 'errors' => $errors]));
        $this->assertSame(
            ' prod : ' . Connection::errorLabels()[PortainerException::FORBIDDEN],
            Connection::errorsMessage(['status' => Connection::STATUS_PARTIAL, 'errors' => $errors])
        );
    }

    public function testTraefikMessageSumsEveryCheck(): void
    {
        $counts = ['routes' => 12, 'not_applied' => 7];
        foreach (TraefikMapper::CHECKS as $i => $check) {
            $counts[$check] = 100 * ($i + 1);
        }
        $message = Connection::traefikMessage(['status' => Connection::STATUS_OK, 'counts' => $counts]);

        $this->assertStringContainsString('12', $message);
        $this->assertStringContainsString('7', $message);
        $this->assertStringContainsString((string) array_sum(array_map(
            static fn (int $i): int => 100 * ($i + 1),
            array_keys(TraefikMapper::CHECKS)
        )), $message);
    }

    public function testImportMessageFollowsTheConnectionType(): void
    {
        $wud = self::connection(Connection::TYPE_WUD)->importMessage([
            'status'     => Connection::STATUS_OK,
            'containers' => 23,
            'services'   => 19,
            'unmatched'  => 4,
            'tickets'    => ['created' => 2, 'followups' => 0],
        ]);
        foreach (['23', '19', '4'] as $count) {
            $this->assertStringContainsString($count, $wud);
        }
        $this->assertStringEndsWith(Connection::ticketsMessage(['created' => 2, 'followups' => 0]), $wud);

        $traefikReport = ['status' => Connection::STATUS_OK, 'counts' => ['routes' => 31]];
        $this->assertSame(
            Connection::traefikMessage($traefikReport),
            self::connection(Connection::TYPE_TRAEFIK)->importMessage($traefikReport)
        );

        $kubernetesReport = ['status' => Connection::STATUS_OK, 'namespaces' => 6];
        $this->assertSame(
            Connection::kubernetesMessage($kubernetesReport),
            self::connection(Connection::TYPE_KUBERNETES)->importMessage($kubernetesReport)
        );

        $failed = self::connection(Connection::TYPE_TRAEFIK)->importMessage([
            'status' => Connection::STATUS_ERROR,
            'errors' => [['code' => TraefikException::UNAUTHORIZED]],
        ]);
        $this->assertStringContainsString(Connection::errorLabels()[TraefikException::UNAUTHORIZED], $failed);
    }

    public function testEveryAutomaticActionHasItsOwnDescription(): void
    {
        $descriptions = [];
        foreach (
            [
                Installer::CRON_REGISTRY, Installer::CRON_HARBOR, Installer::CRON_KUBERNETES, Installer::CRON_WUD,
                Installer::CRON_NAME, Installer::CRON_PROXMOX, Installer::CRON_FALCO,
                Installer::CRON_DOCKER,
            ] as $name
        ) {
            $info = Connection::cronInfo($name);
            $this->assertArrayHasKey('description', $info);
            $this->assertNotSame('', $info['description']);
            $descriptions[] = $info['description'];
        }
        $this->assertCount(8, array_unique($descriptions));
    }

    public function testEachTypeBuildsItsClientWithoutNetworkCall(): void
    {
        $this->assertInstanceOf(PortainerClient::class, self::connection(Connection::TYPE_PORTAINER)->getClient());
        $this->assertInstanceOf(WudClient::class, self::connection(Connection::TYPE_WUD)->getWudClient());
        $this->assertInstanceOf(TraefikClient::class, self::connection(Connection::TYPE_TRAEFIK)->getTraefikClient());
        $this->assertInstanceOf(
            KubernetesClient::class,
            self::connection(Connection::TYPE_KUBERNETES)->getKubernetesClient()
        );
        $harbor = self::connection(Connection::TYPE_HARBOR);
        $this->assertInstanceOf(RegistryClient::class, $harbor->getRegistryClient());
        $this->assertInstanceOf(HarborClient::class, $harbor->getHarborClient());
    }

    public function testWudConnectionTestCountsContainersOrGivesTheErrorLabel(): void
    {
        $wud = self::connection(Connection::TYPE_WUD, 'https://wud.exemple.test:3000');
        $ok = $wud->testWudConnection(new WudClient(
            'https://wud.exemple.test:3000',
            '',
            '',
            static fn (string $url): string => str_ends_with($url, '/api/app')
                ? '{"version":"8.1.1"}'
                : '[{"id":"c1"},{"id":"c2"},{"id":"c3"}]'
        ));
        $this->assertTrue($ok['ok']);
        $this->assertStringContainsString('8.1.1', $ok['message']);
        $this->assertStringContainsString('3', $ok['message']);

        $refused = $wud->testWudConnection(new WudClient(
            'https://wud.exemple.test:3000',
            'lecteur',
            'mot_de_passe_fictif',
            static fn (): string => throw new \RuntimeException('HTTP 401')
        ));
        $this->assertFalse($refused['ok']);
        $this->assertSame(Connection::errorLabels()[WudException::UNAUTHORIZED], $refused['message']);
        $this->assertStringNotContainsString('mot_de_passe_fictif', $refused['message']);
    }

    public function testTraefikConnectionTestCountsRoutesOrGivesTheErrorLabel(): void
    {
        $traefik = self::connection(Connection::TYPE_TRAEFIK, 'https://traefik.exemple.test');
        $ok = $traefik->testTraefikConnection(new TraefikClient(
            'https://traefik.exemple.test',
            '',
            '',
            static fn (string $url): string => str_ends_with($url, '/api/version')
                ? '{"Version":"3.1.2"}'
                : '[{"name":"web@docker"},{"name":"api@internal"}]'
        ));
        $this->assertTrue($ok['ok']);
        $this->assertStringContainsString('3.1.2', $ok['message']);
        $this->assertStringContainsString('2', $ok['message']);

        $unexpected = $traefik->testTraefikConnection(new TraefikClient(
            'https://traefik.exemple.test',
            '',
            '',
            static fn (): string => '{"pas":"une liste"}'
        ));
        $this->assertFalse($unexpected['ok']);
        $this->assertSame(Connection::errorLabels()[TraefikException::UNEXPECTED], $unexpected['message']);
    }

    public function testCertificateAuthorityMustBeReadableCertificates(): void
    {
        $this->assertFalse(Connection::isCertificate(''));
        $this->assertFalse(Connection::isCertificate('pas un certificat'));
        $this->assertFalse(Connection::isCertificate(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
        // Marqueur présent mais bloc jamais fermé : refusé.
        $this->assertFalse(Connection::isCertificate("-----BEGIN CERTIFICATE-----\nAAAA\n"));
        $this->assertFalse(Connection::isCertificate(
            '-----BEGIN CERTIFICATE-----' . str_repeat('A', 70000) . '-----END CERTIFICATE-----'
        ));

        $pem = self::selfSignedCertificate();
        $this->assertTrue(Connection::isCertificate($pem));
        // Chaîne de deux certificats lisibles : acceptée ; un seul illisible suffit à refuser.
        $this->assertTrue(Connection::isCertificate($pem . "\n" . $pem));
        $this->assertFalse(Connection::isCertificate(
            $pem . "\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
    }

    /** Certificat autosigné fictif, créé pour le test (aucune clé ni certificat versionné). */
    private static function selfSignedCertificate(): string
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertNotFalse($key);
        $csr = openssl_csr_new(['commonName' => 'ca.exemple.test'], $key, ['digest_alg' => 'sha256']);
        self::assertInstanceOf(\OpenSSLCertificateSigningRequest::class, $csr);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        self::assertNotFalse($certificate);
        self::assertTrue(openssl_x509_export($certificate, $pem));

        return (string) $pem;
    }
}

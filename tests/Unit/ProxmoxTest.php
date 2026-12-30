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

use GlpiPlugin\Dockerinventory\Compat\UrlNotAllowedException;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxClient;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxException;
use GlpiPlugin\Dockerinventory\Proxmox\ProxmoxMapper;
use GlpiPlugin\Dockerinventory\Tests\ProxmoxFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Lecture de Proxmox VE (#82) : client de l'API contre le faux Proxmox VE servi en mémoire, et
 * traduction des réponses.
 */
final class ProxmoxTest extends TestCase
{
    private const NOW = '2026-06-30 12:00:00';

    /**
     * @return array<string, mixed>
     */
    private static function details(int $vmid, string $node = 'pve-01', string $since = ''): array
    {
        $data = ProxmoxFixture::load();
        $base = '/nodes/' . $node . '/lxc';
        $row = array_values(array_filter($data[$base], static fn (array $r): bool => (int) $r['vmid'] === $vmid))[0];

        return ProxmoxMapper::details(
            $row,
            $data[$base . '/' . $vmid . '/config'],
            $data[$base . '/' . $vmid . '/interfaces'] ?? [],
            $since
        );
    }

    public function testClientReadsUnderTheAddressWithTheTokenHeader(): void
    {
        $calls = [];
        $client = ProxmoxFixture::client(ProxmoxFixture::load(), [], $calls);

        $this->assertSame('9.0.3', $client->version());
        $this->assertCount(2, $client->nodes());
        $this->assertCount(3, $client->containers('pve-01'));
        $this->assertSame('debian', $client->config('pve-01', 101)['ostype']);
        $this->assertCount(3, $client->interfaces('pve-01', 101));
        $this->assertCount(2, $client->templateStorages('pve-01'));
        $this->assertCount(1, $client->templates('pve-01', 'local'));
        $this->assertSame(7, $client->requests());
        $this->assertSame(['current' => 1], $calls[3][1]);
        foreach ($calls as $call) {
            $this->assertSame(
                'PVEAPIToken=' . ProxmoxFixture::TOKEN_ID . '=' . ProxmoxFixture::SECRET,
                $call[2]['Authorization']
            );
        }
    }

    /**
     * @return iterable<string, array{\Throwable, string}>
     */
    public static function errorProvider(): iterable
    {
        // Le numéro du conteneur dans l'adresse n'est jamais pris pour un code HTTP.
        $url = ' returned for "https://proxmox.exemple.test:8006/api2/json/nodes/pve-02/lxc/403/config".';
        yield '401' => [new \RuntimeException('HTTP 401' . $url), ProxmoxException::UNAUTHORIZED];
        yield '403' => [new \RuntimeException('HTTP 403' . $url), ProxmoxException::FORBIDDEN];
        yield '404' => [new \RuntimeException('HTTP 404' . $url), ProxmoxException::NOT_FOUND];
        yield '500' => [new \RuntimeException('HTTP 500' . $url), ProxmoxException::SERVER_ERROR];
        yield '595' => [new \RuntimeException('HTTP 595' . $url), ProxmoxException::UNREACHABLE];
        yield 'réseau privé' => [new \RuntimeException('IP is blocked for "x".'), ProxmoxException::PRIVATE_NETWORK];
        yield 'certificat' => [new \RuntimeException('SSL certificate problem'), ProxmoxException::CERTIFICATE];
        yield 'liste GLPI' => [new UrlNotAllowedException(), ProxmoxException::URL_NOT_ALLOWED];
        $timeout = new \RuntimeException('Idle timeout ' . ProxmoxFixture::SECRET);
        yield 'délai' => [$timeout, ProxmoxException::UNREACHABLE];
    }

    #[DataProvider('errorProvider')]
    public function testErrorsBecomeStableCodes(\Throwable $error, string $code): void
    {
        $transport = static function () use ($error): string {
            throw $error;
        };
        $this->expectExceptionMessageMatches('/^' . $code . '$/');
        (new ProxmoxClient('https://proxmox.exemple.test', 'a@pve!b', 'x', null, $transport))->nodes();
    }

    public function testUnexpectedAnswersAreRefused(): void
    {
        foreach (['<html>', '{"data":null}', '{"data":{"a":1}}'] as $body) {
            $client = new ProxmoxClient('https://x.test', 'a@pve!b', 'x', null, static fn (): string => $body);
            try {
                $client->nodes();
                $this->fail('Exception attendue : ' . $body);
            } catch (ProxmoxException $e) {
                $this->assertSame(ProxmoxException::UNEXPECTED, $e->getMessage());
            }
        }
    }

    public function testTokenIdentifierFormat(): void
    {
        $this->assertSame(1, preg_match(ProxmoxClient::TOKEN_ID, ProxmoxClient::EXAMPLE_TOKEN_ID));
        foreach (['glpi@pve', 'glpi!jeton', '', "glpi@pve!a\nX: y", 'glpi@pve!a=b'] as $invalid) {
            $this->assertSame(0, preg_match(ProxmoxClient::TOKEN_ID, $invalid), $invalid);
        }
    }

    public function testContainerValues(): void
    {
        $rows = ProxmoxFixture::load()['/nodes/pve-01/lxc'];
        $web = ProxmoxMapper::container($rows[0]);
        $this->assertSame('pve:101', $web['service_uid']);
        $this->assertSame(101, ProxmoxMapper::vmid($web['service_uid']));
        $this->assertSame(['ct-web-01', 'running', 1, 1], [
            $web['name'], $web['state'], $web['replicas'], $web['running_replicas'],
        ]);
        $this->assertSame(0, ProxmoxMapper::container($rows[1])['running_replicas']);
        $template = ProxmoxMapper::container($rows[2]);
        $this->assertSame([ProxmoxMapper::STATE_TEMPLATE, 0], [$template['state'], $template['replicas']]);
        $this->assertNull(ProxmoxMapper::container(['name' => 'sans identifiant']));
        $this->assertSame('CT 7', ProxmoxMapper::container(['vmid' => 7])['name']);
        $this->assertSame(0, ProxmoxMapper::vmid('autre:7'));
    }

    public function testDetailsKeepOnlyUsefulFields(): void
    {
        $web = self::details(101);
        $this->assertSame(['192.0.2.10', '2001:db8::10'], $web['ips']);
        $this->assertSame(['prod', 'web'], $web['tags']);
        $this->assertSame([2, 1.5, 1024, 512, '8G'], [
            $web['cores'], $web['cpulimit'], $web['memory'], $web['swap'], $web['disk'],
        ]);
        $this->assertFalse($web['privileged']);
        $this->assertSame([], $web['host_mounts']);
        $this->assertStringNotContainsString('secret_dans', (string) json_encode($web));

        // Adresse fixe de la configuration quand le conteneur n'en donne aucune.
        $this->assertSame(['192.0.2.40'], self::details(403, 'pve-02')['ips']);
        $this->assertSame('vmbr1', ProxmoxMapper::bridges(
            ProxmoxFixture::load()['/nodes/pve-01/lxc/102/config']
        ));
    }

    public function testRisks(): void
    {
        $this->assertSame('[]', ProxmoxMapper::hardening(self::details(101), self::NOW));

        $old = self::details(102, 'pve-01', '2026-05-01 00:00:00');
        $this->assertSame(['/mnt/bindmounts/shared', '/etc', '/srv/donnees'], $old['host_mounts']);
        $findings = HardeningMapper::decode(ProxmoxMapper::hardening($old, self::NOW)) ?? [];
        $byCode = array_column($findings, 'detail', 'code');
        $this->assertEqualsCanonicalizing([
            HardeningMapper::LXC_PRIVILEGED, HardeningMapper::SENSITIVE_MOUNT, HardeningMapper::LXC_HOST_MOUNT,
            HardeningMapper::LXC_NESTING, HardeningMapper::LXC_STOPPED_ONBOOT,
        ], array_keys($byCode));
        $this->assertSame('/mnt/bindmounts/shared, /srv/donnees', $byCode[HardeningMapper::LXC_HOST_MOUNT]);
        $this->assertSame('2026-05-01', $byCode[HardeningMapper::LXC_STOPPED_ONBOOT]);

        // Arrêté depuis peu : rien à signaler.
        $recent = ProxmoxMapper::hardening(self::details(102, 'pve-01', '2026-06-20 00:00:00'), self::NOW);
        $this->assertStringNotContainsString(HardeningMapper::LXC_STOPPED_ONBOOT, $recent);
    }

    /**
     * @return iterable<string, array{string, string, string, string, string}>
     */
    public static function systemProvider(): iterable
    {
        yield 'version à part' => ['debian', 'Debian GNU/Linux', '12 (bookworm)', 'debian', '12'];
        yield 'version dans le nom' => ['ubuntu', 'Ubuntu 22.04.4 LTS', '', 'ubuntu', '22.04.4'];
        yield 'famille centos' => ['centos', 'Rocky Linux', '9.3', 'rocky-linux', '9.3'];
        yield 'CentOS Stream' => ['centos', 'CentOS Stream', '9', 'centos-stream', '9'];
        yield 'autre famille' => ['alpine', 'Debian GNU/Linux', '12', '', ''];
        yield 'non géré par Proxmox VE' => ['unmanaged', 'Debian GNU/Linux', '12', 'debian', '12'];
        yield 'inconnu de GLPI' => ['debian', '', '', '', ''];
        yield 'sans version' => ['debian', 'Debian GNU/Linux', '', '', ''];
        yield 'système non suivi' => ['archlinux', 'Arch Linux', '1', '', ''];
    }

    #[DataProvider('systemProvider')]
    public function testSystem(string $type, string $name, string $version, string $product, string $expected): void
    {
        $system = ProxmoxMapper::system($type, $name, $version);
        $this->assertSame([$product, $expected], [$system['os_product'], $system['os_version']]);
        $this->assertNotSame('', $system['os_name']);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function templateProvider(): iterable
    {
        yield 'debian' => ['debian-10-standard_10.7-1_amd64.tar.gz', 'debian', '10'];
        yield 'alpine' => ['alpine-3.12-default_20200823_amd64.tar.xz', 'alpine-linux', '3.12'];
        yield 'ubuntu' => ['ubuntu-20.04-standard_20.04-1_amd64.tar.gz', 'ubuntu', '20.04'];
        yield 'stream' => ['centos-9-stream-default_20221109_amd64.tar.xz', 'centos-stream', '9'];
        yield 'rocky' => ['rockylinux-9-default_20221109_amd64.tar.xz', 'rocky-linux', '9'];
        yield 'sans version' => ['archlinux-base_20201024-1_amd64.tar.gz', '', ''];
        yield 'courant' => ['gentoo-current-default_20200310_amd64.tar.xz', '', ''];
        yield 'maison' => ['mon-image.tar.zst', '', ''];
    }

    #[DataProvider('templateProvider')]
    public function testTemplate(string $file, string $product, string $version): void
    {
        $template = ProxmoxMapper::template(['volid' => 'local:vztmpl/' . $file]);
        $this->assertSame([$file, $product, $version], [
            $template['name'], $template['product'], $template['version'],
        ]);
        $this->assertNull(ProxmoxMapper::template(['volid' => 'local:iso/' . $file]));
    }
}

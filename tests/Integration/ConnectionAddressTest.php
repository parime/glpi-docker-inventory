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
use PHPUnit\Framework\TestCase;

/**
 * Adresse des sources en champs séparés (issue #143) : le formulaire envoie l'hôte, le port et le
 * chemin, jamais une URL ; le serveur ajoute le schéma et garde l'adresse complète cohérente. Les
 * connexions de ces tests sont inactives (aucune tâche automatique ne les lit).
 */
final class ConnectionAddressTest extends TestCase
{
    /** @var list<int> */
    private array $ids = [];

    protected function tearDown(): void
    {
        foreach ($this->ids as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    /**
     * @param array<string, mixed> $input
     */
    private function add(array $input): int
    {
        $id = (int) (new Connection())->add($input + [
            'name'        => 'Adresse PHPUnit ' . bin2hex(random_bytes(4)),
            'entities_id' => 0,
            'is_active'   => 0,
        ]);
        if ($id > 0) {
            $this->ids[] = $id;
        }

        return $id;
    }

    private function connection(int $id): Connection
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return $connection;
    }

    public function testHarborFormWithoutUrlGetsHttpsAddress(): void
    {
        $id = $this->add([
            'type'       => Connection::TYPE_HARBOR,
            'host'       => 'Harbor.Exemple.test',
            'port'       => '8443',
            'base_path'  => '',
            'allow_http' => 0,
        ]);
        $this->assertGreaterThan(0, $id);
        $harbor = $this->connection($id);
        $this->assertSame('https://harbor.exemple.test:8443', $harbor->fields['url']);
        $this->assertSame('harbor.exemple.test', $harbor->fields['host']);
        $this->assertSame(8443, (int) $harbor->fields['port']);
        $this->assertSame('', $harbor->fields['base_path']);
        $this->assertSame(0, (int) $harbor->fields['allow_http']);
    }

    public function testEveryTypeAcceptsSeparateFields(): void
    {
        $cases = [
            Connection::TYPE_PORTAINER  => ['portainer.exemple.test', '9443', '/portainer',
                'https://portainer.exemple.test:9443/portainer'],
            Connection::TYPE_WUD        => ['192.0.2.20', '3000', '', 'https://192.0.2.20:3000'],
            Connection::TYPE_TRAEFIK    => ['traefik.exemple.test', '', '', 'https://traefik.exemple.test'],
            Connection::TYPE_GHCR       => ['ghcr.io', '', '', 'https://ghcr.io'],
            Connection::TYPE_FALCO      => ['falco.exemple.test', '2802', '', 'https://falco.exemple.test:2802'],
            Connection::TYPE_KUBERNETES => ['2001:db8::6', '6443', '/k8s/clusters/c-ab12',
                'https://[2001:db8::6]:6443/k8s/clusters/c-ab12'],
        ];
        foreach ($cases as $type => [$host, $port, $path, $url]) {
            $id = $this->add([
                'type'      => $type,
                'host'      => $host,
                'port'      => $port,
                'base_path' => $path,
                'api_key'   => 'cle_fictive_adresse',
            ]);
            $this->assertGreaterThan(0, $id, $type);
            $this->assertSame($url, $this->connection($id)->fields['url'], $type);
        }
    }

    public function testHttpOnlyWhenChosenAndNeverForKubernetes(): void
    {
        $id = $this->add([
            'type'       => Connection::TYPE_WUD,
            'host'       => 'wud.exemple.test',
            'port'       => '3000',
            'allow_http' => 1,
        ]);
        $this->assertSame('http://wud.exemple.test:3000', $this->connection($id)->fields['url']);

        // Protocole seul changé : adresse recalculée avec les champs enregistrés.
        $this->assertTrue($this->connection($id)->update(['id' => $id, 'allow_http' => 0]));
        $wud = $this->connection($id);
        $this->assertSame('https://wud.exemple.test:3000', $wud->fields['url']);
        $this->assertSame(0, (int) $wud->fields['allow_http']);

        $k8s = $this->add([
            'type'       => Connection::TYPE_KUBERNETES,
            'host'       => 'kubernetes.exemple.test',
            'port'       => '6443',
            'allow_http' => 1,
            'api_key'    => 'jeton_fictif_adresse',
        ]);
        $this->assertSame('https://kubernetes.exemple.test:6443', $this->connection($k8s)->fields['url']);
    }

    /**
     * Le secret enregistré reste lié à son serveur, pour chaque type de source.
     */
    public function testSavedSecretStaysWithItsServer(): void
    {
        $types = [Connection::TYPE_PORTAINER, Connection::TYPE_WUD, Connection::TYPE_HARBOR,
            Connection::TYPE_KUBERNETES, Connection::TYPE_TRAEFIK, Connection::TYPE_FALCO, Connection::TYPE_GHCR];
        foreach ($types as $type) {
            $id = $this->add([
                'type'    => $type,
                'host'    => 'source.exemple.test',
                'port'    => '8443',
                'api_key' => 'cle_fictive_un',
            ]);
            $this->assertGreaterThan(0, $id, $type);
            $same = ['id' => $id, 'host' => 'Source.exemple.test', 'port' => '8443', 'api_key' => ''];

            // Même serveur : rien à saisir de nouveau, même avec un autre chemin.
            $this->assertTrue($this->connection($id)->update($same + ['base_path' => '/base']), $type);
            $this->assertTrue($this->connection($id)->update(['id' => $id, 'comment' => 'note']), $type);
            $this->assertSame('cle_fictive_un', $this->connection($id)->getDecryptedApiKey(), $type);

            // Autre hôte, autre port ou adresse complète, sans clé : rien n'est enregistré.
            $others = [['host' => 'autre.exemple.test'], ['port' => '9443'], ['url' => 'https://autre.exemple.test']];
            foreach ($others as $other) {
                $this->assertFalse($this->connection($id)->update(['id' => $id] + $other), $type);
                $saved = $this->connection($id);
                $this->assertSame('https://source.exemple.test:8443/base', $saved->fields['url'], $type);
                $this->assertSame('cle_fictive_un', $saved->getDecryptedApiKey(), $type);
            }

            // Clé saisie de nouveau : l'adresse change.
            $this->assertTrue($this->connection($id)->update(
                ['id' => $id, 'host' => 'autre.exemple.test', 'api_key' => 'cle_fictive_deux']
            ), $type);
            $saved = $this->connection($id);
            $this->assertSame('autre.exemple.test', $saved->fields['host'], $type);
            $this->assertSame('cle_fictive_deux', $saved->getDecryptedApiKey(), $type);
        }
    }

    public function testProtocolChangeOrErasedSecret(): void
    {
        $id = $this->add([
            'type'    => Connection::TYPE_WUD,
            'host'    => 'wud.exemple.test',
            'port'    => '3000',
            'api_key' => 'cle_fictive_un',
        ]);
        $this->assertFalse($this->connection($id)->update(['id' => $id, 'allow_http' => 1]));
        $this->assertSame('https://wud.exemple.test:3000', $this->connection($id)->fields['url']);

        $this->assertTrue($this->connection($id)->update(['id' => $id, 'allow_http' => 1, '_clear_api_key' => 1]));
        $this->assertSame('http://wud.exemple.test:3000', $this->connection($id)->fields['url']);
        $this->assertSame('', $this->connection($id)->getDecryptedApiKey());
        // Sans secret enregistré, l'adresse change librement.
        $this->assertTrue($this->connection($id)->update(['id' => $id, 'host' => 'autre.exemple.test']));
    }

    public function testInvalidFieldsAreRefused(): void
    {
        $base = ['type' => Connection::TYPE_HARBOR];
        $this->assertSame(0, $this->add($base + ['host' => 'harbor exemple.test', 'port' => '']));
        $this->assertSame(0, $this->add($base + ['host' => 'harbor.exemple.test', 'port' => '70000']));
        $this->assertSame(0, $this->add($base + ['host' => 'harbor.exemple.test', 'base_path' => '/../x']));
        $this->assertSame(0, $this->add($base + ['host' => 'ftp://harbor.exemple.test']));
        $this->assertSame(0, $this->add($base + ['host' => '']));

        $id = $this->add($base + ['host' => 'harbor.exemple.test']);
        $this->assertFalse($this->connection($id)->update(['id' => $id, 'host' => 'user@harbor.exemple.test']));
        $this->assertSame('https://harbor.exemple.test', $this->connection($id)->fields['url']);
    }

    public function testDirectUrlStillAcceptedAndSplit(): void
    {
        $id = $this->add([
            'type'       => Connection::TYPE_PORTAINER,
            'url'        => 'http://portainer.exemple.test:9000/portainer/',
            'allow_http' => 1,
            'api_key'    => 'ptr_fictive_cle_adresse',
        ]);
        $this->assertGreaterThan(0, $id);
        $portainer = $this->connection($id);
        $this->assertSame('http://portainer.exemple.test:9000/portainer', $portainer->fields['url']);
        $this->assertSame('portainer.exemple.test', $portainer->fields['host']);
        $this->assertSame(9000, (int) $portainer->fields['port']);
        $this->assertSame('/portainer', $portainer->fields['base_path']);
        $this->assertSame(1, (int) $portainer->fields['allow_http']);

        // HTTPS sans « Utiliser HTTP » : le choix enregistré suit le schéma de l'adresse.
        $https = $this->add([
            'type'       => Connection::TYPE_PORTAINER,
            'url'        => 'https://portainer.exemple.test',
            'allow_http' => 1,
            'api_key'    => 'ptr_fictive_cle_adresse',
        ]);
        $this->assertSame(0, (int) $this->connection($https)->fields['allow_http']);

        // http sans l'avoir choisi : refusé comme avant.
        $this->assertSame(0, $this->add([
            'type'    => Connection::TYPE_PORTAINER,
            'url'     => 'http://portainer.exemple.test:9000',
            'api_key' => 'ptr_fictive_cle_adresse',
        ]));
    }
}

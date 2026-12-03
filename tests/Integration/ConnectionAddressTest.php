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
 * Issue #143 : le formulaire d'une connexion envoie le protocole, le nom et le port séparément, sans
 * URL complète (un pare-feu applicatif bloquait l'enregistrement) ; le serveur rebâtit l'adresse.
 */
final class ConnectionAddressTest extends TestCase
{
    private int $entityId = 0;

    /** @var list<int> */
    private array $connections = [];

    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(4));
        $this->entityId = (int) (new \Entity())->add(['name' => 'PHPUnit Adresse ' . $suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    protected function tearDown(): void
    {
        foreach ($this->connections as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        (new \Entity())->delete(['id' => $this->entityId], true);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    /**
     * @param array<string, mixed> $input
     */
    private function add(array $input): int|false
    {
        $id = (new Connection())->add($input + [
            'name'        => 'Connexion PHPUnit ' . bin2hex(random_bytes(4)),
            'entities_id' => $this->entityId,
        ]);
        if ($id !== false) {
            $this->connections[] = (int) $id;
        }

        return $id;
    }

    private function storedUrl(int $id): string
    {
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($id));

        return (string) $connection->fields['url'];
    }

    public function testHarborAddressIsRebuiltFromItsParts(): void
    {
        $id = $this->add([
            'type'          => Connection::TYPE_HARBOR,
            '_url_scheme'   => 'https',
            '_url_address'  => 'harbor.exemple.test',
            '_url_port'     => '',
        ]);
        $this->assertNotFalse($id);
        $this->assertSame('https://harbor.exemple.test', $this->storedUrl((int) $id));

        // Modification : port et chemin, toujours sans URL dans la requête.
        $this->assertTrue((new Connection())->update([
            'id'           => (int) $id,
            '_url_scheme'  => 'https',
            '_url_address' => '192.0.2.10/registre',
            '_url_port'    => '8443',
        ]));
        $this->assertSame('https://192.0.2.10:8443/registre', $this->storedUrl((int) $id));
    }

    public function testHttpStillNeedsTheExplicitPermission(): void
    {
        $parts = ['type' => Connection::TYPE_WUD, '_url_scheme' => 'http', '_url_address' => 'wud.exemple.test',
            '_url_port' => '3000'];
        $this->assertFalse($this->add($parts));
        $id = $this->add($parts + ['allow_http' => 1]);
        $this->assertNotFalse($id);
        $this->assertSame('http://wud.exemple.test:3000', $this->storedUrl((int) $id));
    }

    public function testKubernetesStaysHttpsWhateverTheSchemeSent(): void
    {
        $id = $this->add([
            'type'         => Connection::TYPE_KUBERNETES,
            'api_key'      => 'jeton_fictif_k8s',
            '_url_scheme'  => 'http',
            '_url_address' => 'kubernetes.exemple.test',
            '_url_port'    => '6443',
        ]);
        $this->assertNotFalse($id);
        $this->assertSame('https://kubernetes.exemple.test:6443', $this->storedUrl((int) $id));
    }

    public function testInvalidPartsAreRefused(): void
    {
        $base = ['type' => Connection::TYPE_HARBOR, '_url_scheme' => 'https'];
        $this->assertFalse($this->add($base + ['_url_address' => '', '_url_port' => '']));
        $this->assertFalse($this->add($base + ['_url_address' => 'harbor.exemple.test', '_url_port' => '70000']));
        $this->assertFalse($this->add($base + ['_url_address' => 'harbor.exemple.test:443', '_url_port' => '8443']));
        $this->assertFalse($this->add($base + ['_url_address' => 'harbor.exemple.test/?x=1', '_url_port' => '']));
    }

    public function testFullUrlIsStillAcceptedForDirectCalls(): void
    {
        $id = $this->add([
            'type'    => Connection::TYPE_PORTAINER,
            'url'     => 'https://portainer.exemple.test:9443/',
            'api_key' => 'ptr_fictive_cle_adresse',
        ]);
        $this->assertNotFalse($id);
        $this->assertSame('https://portainer.exemple.test:9443', $this->storedUrl((int) $id));
    }
}

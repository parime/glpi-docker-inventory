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

use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Portainer\PortainerException;
use GlpiPlugin\Dockerinventory\Service;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Parcours d'une connexion : saisie gardée après un refus, sans le secret ; état, raison d'un échec et étape
 * suivante en tête de fiche ; sources en échec annoncées. Repères techniques, jamais un texte traduit.
 */
final class ConnectionFormTest extends TestCase
{
    use PageTrait;

    /** @var list<int> */
    private array $ids = [];

    protected function setUp(): void
    {
        $this->trackSession();
        unset($_SESSION['saveInput'][Connection::class]);
    }

    protected function tearDown(): void
    {
        foreach ($this->ids as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        unset($_SESSION['saveInput'][Connection::class]);
        $this->untrackSession();
    }

    private static function secret(): string
    {
        return 'cle-' . 'fictive-formulaire';
    }

    /**
     * @param array<string, mixed> $values
     */
    private function connection(array $values = []): Connection
    {
        global $DB;

        $connection = new Connection();
        $id = (int) $connection->add([
            'name'        => 'Fiche PHPUnit ' . bin2hex(random_bytes(4)),
            'type'        => Connection::TYPE_PORTAINER,
            'host'        => 'portainer.exemple.test',
            'api_key'     => self::secret(),
            'entities_id' => 0,
            'is_active'   => 0,
        ]);
        self::assertGreaterThan(0, $id);
        $this->ids[] = $id;
        if ($values !== []) {
            $DB->update(Connection::getTable(), $values, ['id' => $id]);
        }
        self::assertTrue($connection->getFromDB($id));

        return $connection;
    }

    private static function form(int $id, string $type = Connection::TYPE_PORTAINER): string
    {
        $_GET['type'] = $type;
        try {
            return self::rendered(static function () use ($id, $type): void {
                $connection = new Connection();
                $connection->showForm($id, ['type' => $type]);
            });
        } finally {
            unset($_GET['type']);
        }
    }

    private static function value(string $html, string $name): string
    {
        preg_match('/<input\b[^>]*\bname="' . $name . '"[^>]*>/s', $html, $input);
        preg_match('/\bvalue="([^"]*)"/', $input[0] ?? '', $value);

        return $value[1] ?? '';
    }

    public function testNewConnectionProposesTheSchemaDefaults(): void
    {
        $html = self::form(0);

        self::assertSame('90', self::value($html, 'ticket_eol_days'));
        self::assertStringNotContainsString('dockerinventory-restored', $html);
        self::assertStringNotContainsString('dockerinventory-connection-state', $html);
        self::assertStringContainsString(htmlescape(ConfigPage::url()), $html);
    }

    public function testRefusedAddGivesTheInputBackWithoutTheSecret(): void
    {
        $id = (new Connection())->add([
            'add'             => '1',
            'name'            => 'Saisie gardée',
            'type'            => Connection::TYPE_PORTAINER,
            'host'            => 'mon serveur',
            'api_key'         => self::secret(),
            'ticket_eol_days' => '30',
            'entities_id'     => 0,
        ]);

        self::assertFalse($id);
        self::assertArrayHasKey(Connection::class, $_SESSION['saveInput']);
        self::assertStringNotContainsString(self::secret(), (string) json_encode($_SESSION['saveInput']));
        $html = self::form(0);
        self::assertSame('mon serveur', self::value($html, 'host'));
        self::assertSame('30', self::value($html, 'ticket_eol_days'));
        self::assertStringContainsString('dockerinventory-restored', $html);
        self::assertStringNotContainsString('_clear_api_key', $html);
        self::assertStringNotContainsString('dockerinventory-restored', self::form(0), 'Rendue une seule fois.');
    }

    public function testRefusedUpdateGivesTheInputBackAndChangesNothing(): void
    {
        $connection = $this->connection();
        $id = (int) $connection->getID();
        $stored = $connection->fields['api_key'];

        self::assertFalse($connection->update([
            'update'  => '1',
            'id'      => $id,
            'name'    => 'Nom corrigé',
            'host'    => 'mon serveur',
            'api_key' => self::secret(),
            'url'     => 'https://autre.exemple.test',
        ]));
        self::assertStringNotContainsString(self::secret(), (string) json_encode($_SESSION['saveInput']));
        // La fiche d'une autre connexion n'en montre rien et laisse la saisie en place.
        $other = (int) $this->connection()->getID();
        self::assertStringNotContainsString('dockerinventory-restored', self::form($other));

        $html = self::form($id);
        self::assertSame('Nom corrigé', self::value($html, 'name'));
        self::assertSame('mon serveur', self::value($html, 'host'));
        self::assertStringContainsString('dockerinventory-restored', $html);
        self::assertTrue($connection->getFromDB($id));
        self::assertSame('portainer.exemple.test', $connection->fields['host']);
        self::assertSame($stored, $connection->fields['api_key']);
        self::assertStringNotContainsString('dockerinventory-restored', self::form($id));
    }

    public function testAcceptedAddStillStoresTheSecret(): void
    {
        $connection = new Connection();
        $id = (int) $connection->add([
            'add'         => '1',
            'name'        => 'Secret PHPUnit ' . bin2hex(random_bytes(4)),
            'type'        => Connection::TYPE_PORTAINER,
            'host'        => 'portainer.exemple.test',
            'api_key'     => self::secret(),
            'is_active'   => 0,
            'entities_id' => 0,
        ]);
        $this->ids[] = $id;

        self::assertTrue($connection->getFromDB($id));
        self::assertSame(self::secret(), (new \GLPIKey())->decrypt($connection->fields['api_key']));
        self::assertArrayNotHasKey(Connection::class, $_SESSION['saveInput'] ?? []);
    }

    public function testFailedConnectionShowsWhyAndWhereToAllowThePrivateNetwork(): void
    {
        $connection = $this->connection([
            'last_import_status' => Connection::STATUS_ERROR,
            'last_import_date'   => '2026-01-05 08:00:00',
            'last_import_report' => json_encode(['errors' => [
                ['code' => PortainerException::PRIVATE_NETWORK, 'endpoint' => 'local'],
                ['code' => PortainerException::PRIVATE_NETWORK, 'endpoint' => 'autre'],
            ]]),
        ]);
        $html = self::form((int) $connection->getID());

        $state = strpos($html, 'id="dockerinventory-connection-state"');
        self::assertNotFalse($state);
        self::assertLessThan(strpos($html, 'name="host"'), $state, 'Le résultat passe avant les réglages.');
        self::assertSame(1, substr_count($html, 'name="test"'), 'Un seul bouton de test.');
        self::assertStringContainsString('href="#dockerinventory-private-network"', $html);
        self::assertStringContainsString('id="dockerinventory-private-network"', $html);
        // La configuration nomme le menu d'exploitation, sans lien vers lui.
        self::assertStringNotContainsString('front/service.php', $html);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function typeProvider(): array
    {
        $cases = [];
        foreach (
            [
                Connection::TYPE_WUD, Connection::TYPE_HARBOR, Connection::TYPE_KUBERNETES, Connection::TYPE_TRAEFIK,
                Connection::TYPE_AGENT, Connection::TYPE_PROXMOX, Connection::TYPE_FALCO, Connection::TYPE_DOCKER,
                Connection::TYPE_GHCR,
            ] as $type
        ) {
            $workload = in_array($type, [Connection::TYPE_KUBERNETES, Connection::TYPE_DOCKER], true);
            $cases[$type] = [$type, $workload];
        }

        return $cases;
    }

    #[DataProvider('typeProvider')]
    public function testEveryTypeHasOneTestButtonAndFoldedOptions(string $type, bool $workload): void
    {
        $connection = $this->connection(['type' => $type]);
        $html = self::form((int) $connection->getID(), $type);

        self::assertSame(1, substr_count($html, 'name="test"'));
        self::assertSame($workload, str_contains($html, 'id="dockerinventory-options-tickets"'));
        self::assertStringNotContainsString('id="dockerinventory-options-tickets" open', $html);
    }

    public function testActiveOptionIsUnfolded(): void
    {
        $connection = $this->connection(['ticket_vuln_enabled' => 1]);

        self::assertStringContainsString(
            'id="dockerinventory-options-tickets" open',
            self::form((int) $connection->getID())
        );
    }

    public function testFailedSourcesAreListedWithTheirReason(): void
    {
        $failed = (int) $this->connection([
            'is_active'          => 1,
            'last_import_status' => Connection::STATUS_ERROR,
            'last_import_report' => json_encode(['errors' => [['code' => PortainerException::UNAUTHORIZED]]]),
        ])->getID();
        $inactive = (int) $this->connection(['last_import_status' => Connection::STATUS_ERROR])->getID();
        $fine = (int) $this->connection([
            'is_active' => 1, 'last_import_status' => Connection::STATUS_OK,
        ])->getID();

        $failures = array_column(Connection::failures(Connection::sourceRows()), null, 'id');
        self::assertArrayHasKey($failed, $failures);
        self::assertSame(
            Connection::errorLabels()[PortainerException::UNAUTHORIZED],
            $failures[$failed]['reason']
        );
        self::assertArrayNotHasKey($inactive, $failures);
        self::assertArrayNotHasKey($fine, $failures);

        $link = 'connection.form.php?id=' . $failed . '"';
        foreach ([['service.php', []], ['config.php', ['tab' => ConfigPage::TAB_CONNECTIONS]]] as [$file, $get]) {
            $html = $this->page($file, $get);
            $alert = substr($html, (int) strpos($html, 'id="dockerinventory-failures"'), 3000);
            self::assertStringContainsString($link, $alert, $file);
        }
        self::assertTrue(Service::canView());
    }

    public function testEveryIconExistsInGlpi(): void
    {
        $css = '';
        foreach (glob(GLPI_ROOT . '/public/lib/*.css') ?: [] as $file) {
            $css .= (string) file_get_contents($file);
        }
        if (!str_contains($css, '.ti-check')) {
            self::markTestSkipped('Feuilles de style de GLPI non construites.');
        }
        $missing = [];
        $root = dirname(__DIR__, 2);
        foreach (
            [...(glob($root . '/templates/*.twig') ?: []), ...(glob($root . '/src/*.php') ?: [])] as $file
        ) {
            preg_match_all('/\bti-[a-z0-9-]*[a-z0-9]\b/', (string) file_get_contents($file), $icons);
            foreach (array_unique($icons[0]) as $icon) {
                if (preg_match('/\.' . $icon . '(?![a-z0-9-])/', $css) !== 1) {
                    $missing[] = $icon . ' (' . basename($file) . ')';
                }
            }
        }

        self::assertSame([], $missing);
    }
}

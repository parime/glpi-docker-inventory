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

use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleClient;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use PHPUnit\Framework\TestCase;

/**
 * Correspondances image => produit de la fin de support (#35) : image normalisée, produit validé,
 * une seule correspondance par image (ajout comme modification), réservé au droit Configuration en
 * modification ; valeurs affichées d'une évaluation et compte rendu de la mise à jour. Images
 * fictives (registry.exemple.test), supprimées au tearDown. Aucun appel réseau.
 */
final class LifecycleProductTest extends TestCase
{
    private string $suffix = '';

    /** @var array<string, mixed> */
    private array $profile = [];

    /** @var list<int> */
    private array $ids = [];

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->profile = $_SESSION['glpiactiveprofile'];
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    protected function tearDown(): void
    {
        $_SESSION['glpiactiveprofile'] = $this->profile;
        foreach ($this->ids as $id) {
            (new LifecycleProduct())->delete(['id' => $id], true);
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    private function image(string $name): string
    {
        return 'registry.exemple.test/outils/' . $name . '-' . $this->suffix;
    }

    private function add(string $image, string $product): int
    {
        $id = (int) (new LifecycleProduct())->add(['image' => $image, 'product' => $product]);
        if ($id > 0) {
            $this->ids[] = $id;
        }

        return $id;
    }

    private function mapping(int $id): LifecycleProduct
    {
        $mapping = new LifecycleProduct();
        $this->assertTrue($mapping->getFromDB($id));

        return $mapping;
    }

    public function testImageIsNormalizedAndProductLowercased(): void
    {
        $id = $this->add('  Registry.Exemple.test/Outils/API-' . $this->suffix . ':16.2  ', ' PostgreSQL ');

        $this->assertGreaterThan(0, $id);
        $mapping = $this->mapping($id);
        $this->assertSame($this->image('api'), $mapping->fields['image']);
        $this->assertSame('postgresql', $mapping->fields['product']);
    }

    public function testInvalidImageOrProductIsRefusedWithAMessage(): void
    {
        $this->assertSame(0, $this->add('   ', 'postgresql'));
        $this->assertSame(0, $this->add($this->image('web'), 'Produit invalide!'));
        $this->assertSame(0, countElementsInTable(LifecycleProduct::getTable(), ['image' => $this->image('web')]));
        $this->assertNotEmpty($_SESSION['MESSAGE_AFTER_REDIRECT'][ERROR] ?? []);
    }

    public function testOneMappingPerImageOnAddAndUpdate(): void
    {
        $first = $this->add($this->image('base'), 'nodejs');
        $second = $this->add($this->image('autre'), 'python');
        $this->assertGreaterThan(0, $first);
        $this->assertGreaterThan(0, $second);

        // Même image, autre écriture (tag, casse) : refusée.
        $this->assertSame(0, $this->add(strtoupper($this->image('base')) . ':20', 'nodejs'));
        $this->assertSame(1, countElementsInTable(LifecycleProduct::getTable(), ['image' => $this->image('base')]));

        // Modifier une correspondance vers l'image d'une autre : refusé, rien ne change.
        $this->assertFalse($this->mapping($second)->update(['id' => $second, 'image' => $this->image('base')]));
        $this->assertSame($this->image('autre'), $this->mapping($second)->fields['image']);

        // Garder sa propre image en changeant le produit : accepté.
        $this->assertTrue($this->mapping($first)->update([
            'id' => $first, 'image' => $this->image('base'), 'product' => 'node',
        ]));
        $this->assertSame('node', $this->mapping($first)->fields['product']);
    }

    public function testReservedToConfigurationUpdateRight(): void
    {
        $this->assertTrue(LifecycleProduct::canView());
        foreach ([0, READ] as $right) {
            $_SESSION['glpiactiveprofile']['config'] = $right;
            $this->assertFalse(LifecycleProduct::canView());
            $this->assertFalse(LifecycleProduct::canCreate());
            $this->assertFalse(LifecycleProduct::canUpdate());
            $this->assertFalse(LifecycleProduct::canDelete());
            $this->assertFalse(LifecycleProduct::canPurge());
        }
    }

    /**
     * @return array{status: string, reason: string, product: string, cycle: string, eol: string,
     *     days: int|null, latest: string}
     */
    private static function evaluation(string $status, string $eol, ?int $days, string $reason = ''): array
    {
        return [
            'status'  => $status,
            'reason'  => $reason,
            'product' => 'postgresql',
            'cycle'   => '13',
            'eol'     => $eol,
            'days'    => $days,
            'latest'  => '13.20',
        ];
    }

    public function testPresentGivesStatusDetailAndProductPage(): void
    {
        $details = [];
        foreach (
            [
                self::evaluation(CycleMatcher::STATUS_EOL, LifecycleClient::EOL_WITHOUT_DATE, null),
                self::evaluation(CycleMatcher::STATUS_SUPPORTED, '', null),
                self::evaluation(CycleMatcher::STATUS_EOL, '2025-11-13', -30),
                self::evaluation(CycleMatcher::STATUS_SOON, '2027-01-12', 30),
                self::evaluation(CycleMatcher::STATUS_UNKNOWN, '', null, CycleMatcher::REASON_NO_CYCLE),
            ] as $evaluation
        ) {
            $shown = LifecycleProduct::present($evaluation);
            $this->assertSame($evaluation['status'], $shown['status_code']);
            $this->assertSame(LifecycleProduct::statusInfo($evaluation['status']), $shown['status']);
            $this->assertNotSame('', $shown['detail']);
            $details[] = $shown['detail'];
        }
        $this->assertCount(5, array_unique($details));
        $this->assertSame(LifecycleProduct::reasonLabels()[CycleMatcher::REASON_NO_CYCLE], $details[4]);
        $this->assertStringContainsString('30', $details[3]);

        if (LifecycleClient::configuredUrl() === LifecycleClient::DEFAULT_URL) {
            $this->assertSame(
                'https://endoflife.date/postgresql',
                LifecycleProduct::present(self::evaluation(CycleMatcher::STATUS_SUPPORTED, '', null))['product_url']
            );
        }
        $noProduct = ['product' => ''] + self::evaluation(CycleMatcher::STATUS_UNKNOWN, '', null);
        $this->assertSame('', LifecycleProduct::present($noProduct)['product_url']);
    }

    public function testRefreshMessageCountsErrorsAndTickets(): void
    {
        $disabled = LifecycleProduct::refreshMessage(['status' => LifecycleChecker::REPORT_DISABLED]);
        $this->assertNotSame('', $disabled);

        $report = ['products' => 41, 'fetched' => 37, 'cached' => 3, 'not_found' => 1, 'requests' => 38];
        $plain = LifecycleProduct::refreshMessage($report);
        foreach (['41', '37', '38'] as $count) {
            $this->assertStringContainsString($count, $plain);
        }
        $this->assertNotSame($disabled, $plain);

        $full = LifecycleProduct::refreshMessage($report + [
            'errors'  => [['product' => 'a', 'code' => 'x'], ['product' => 'b', 'code' => 'y']],
            'tickets' => ['created' => 53, 'followups' => 59],
        ]);
        $this->assertStringStartsWith($plain . ' ', $full);
        $this->assertStringContainsString('53', $full);
        $this->assertStringContainsString('59', $full);

        $this->assertNotSame('', LifecycleProduct::cronInfo(LifecycleProduct::CRON_NAME)['description']);
    }
}

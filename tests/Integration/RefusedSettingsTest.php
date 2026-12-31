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
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\FormDraft;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\ServiceScore;
use PHPUnit\Framework\TestCase;

/**
 * Réglages refusés : les écrans rendent la saisie, puis de nouveau les valeurs enregistrées.
 */
final class RefusedSettingsTest extends TestCase
{
    use PageTrait;

    protected function setUp(): void
    {
        $this->trackSession();
    }

    protected function tearDown(): void
    {
        $this->untrackSession();
    }

    public function testScoreKeepsWhatWasTyped(): void
    {
        $saved = ServiceScore::settingsView();
        $code = $saved['criteria'][0]['code'];
        $grade = $saved['thresholds'][0]['grade'];
        $view = ServiceScore::settingsView([
            'weights' => [$code => '3'], 'thresholds' => [$grade => '7'], 'min_coverage' => '11',
        ]);

        self::assertSame('3', $view['criteria'][0]['weight']);
        self::assertSame($saved['criteria'][1]['weight'], $view['criteria'][1]['weight']);
        self::assertSame('7', $view['thresholds'][0]['minimum']);
        self::assertSame('11', $view['min_coverage']);
        self::assertSame($saved, ServiceScore::settingsView());
    }

    public function testEnvironmentsAndDigestKeepWhatWasTyped(): void
    {
        $view = ServiceDrift::settingsView(['environment_rules' => 'ligne fausse', 'environment_labels' => 'env']);
        self::assertSame(['ligne fausse', 'env'], [$view['rules'], $view['labels']]);

        $view = Digest::settingsView(false, ['digest_enabled' => '1', 'digest_period' => 'monthly']);
        self::assertTrue($view['settings']['enabled']);
        self::assertSame('monthly', $view['settings']['period']);
        self::assertSame([], $view['settings']['sections']);
    }

    public function testPagesShowTheDraftEscapedThenForgetIt(): void
    {
        $typed = 'ligne "fausse" <b>';
        foreach (
            [
                [ConfigPage::TAB_ENVIRONMENTS, 'environment_rules'],
                [ConfigPage::TAB_LICENSES, 'watched_licenses'],
                [ConfigPage::TAB_LIFECYCLE, 'new_product'],
            ] as [$tab, $field]
        ) {
            FormDraft::keep($tab, [$field => $typed]);
            $html = $this->page('config.php', ['tab' => $tab]);
            self::assertStringContainsString('ligne &quot;fausse&quot; &lt;b&gt;', $html, $tab);
            self::assertStringNotContainsString($typed, $html, $tab);
            self::assertStringNotContainsString('&quot;fausse&quot;', $this->page('config.php', ['tab' => $tab]));
        }
    }
}

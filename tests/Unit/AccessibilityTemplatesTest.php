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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Accessibilité des gabarits : ce qui a été corrigé ne revient pas. Lecture de fichiers seulement, ni GLPI
 * ni base. Le contraste est contrôlé par ScreenContrastTest.
 */
final class AccessibilityTemplatesTest extends TestCase
{
    private const ROOT = __DIR__ . '/../..';

    /** Balise ouvrante, expressions Twig et valeurs entre guillemets comprises. */
    private const ATTRIBUTES = '(?:\{%.*?%\}|\{\{.*?\}\}|"[^"]*"|[^>"])*+';

    public function testIconOnlyControlsHaveAName(): void
    {
        self::assertSame([], self::offenders(
            '#<(a|button|summary)\b' . self::ATTRIBUTES . '>\s*(?:<i\b[^>]*></i>\s*)+</\1>#s',
            static fn (string $control): bool => !str_contains($control, 'aria-label=')
        ), 'Bouton ou lien réduit à une icône : ajouter aria-label.');
    }

    /** Une suppression pose une question, dans la langue de la personne, avant de partir. */
    public function testDeletionsAskForConfirmation(): void
    {
        $forms = [];
        foreach (self::screens() as $path => $source) {
            preg_match_all('#<form\b' . self::ATTRIBUTES . '>.*?</form>#s', $source, $found);
            foreach ($found[0] as $form) {
                if (preg_match('/name="(?:purge_|reset_)|\[delete\]"/', $form) === 1) {
                    $forms[basename($path)] = str_contains($form, 'data-dockerinventory-confirm=');
                }
            }
        }

        self::assertGreaterThanOrEqual(8, count($forms));
        self::assertSame([], array_keys($forms, false, true));
        $setup = (string) file_get_contents(self::ROOT . '/setup.php');
        self::assertStringContainsString("'js/dockerinventory-actions.js'", $setup);
    }

    public function testTableHeadersAreNotEmpty(): void
    {
        self::assertSame(
            [],
            self::offenders('#<th\b' . self::ATTRIBUTES . '>\s*</th>#s'),
            'En-tête de colonne vide : texte en visually-hidden, ou td dans un pied de tableau.'
        );
    }

    public function testWideTablesScrollInTheirOwnFrame(): void
    {
        $screens = self::screens();
        $missing = [];
        foreach ($screens as $path => $source) {
            $name = basename($path);
            // Courriels, tickets et suivis : pas des écrans.
            if (
                preg_match('/<table\b/', $source) !== 1
                || preg_match('/(ticket|followup|notification)/', $name) === 1
            ) {
                continue;
            }
            $callers = array_filter($screens, static fn (string $other): bool => str_contains($other, '/' . $name));
            $framed = static fn (string $text): bool => str_contains($text, 'table-responsive');
            if (!$framed($source) && ($callers === [] || count(array_filter($callers, $framed)) < count($callers))) {
                $missing[] = $name;
            }
        }

        self::assertSame([], $missing, 'Tableau à placer dans un bloc table-responsive (écran de 320 px).');
    }

    public function testImagesHaveATextAlternative(): void
    {
        self::assertSame([], self::offenders(
            '#<(?:img|svg|canvas)\b' . self::ATTRIBUTES . '>#s',
            static fn (string $tag): bool => preg_match('/\b(?:alt|aria-label|aria-hidden)=/', $tag) !== 1
        ), 'Image ou graphique sans texte de remplacement.');
    }

    public function testNoPositiveTabindex(): void
    {
        self::assertSame([], self::offenders('#tabindex="[1-9]#'), 'L\'ordre du clavier suit celui de la page.');
    }

    public function testCommonFilesAreLoaded(): void
    {
        $setup = self::read('setup.php');

        self::assertStringContainsString(
            "[Hooks::ADD_CSS]['dockerinventory'][] = 'css/dockerinventory-a11y.css'",
            $setup
        );
        self::assertStringContainsString(
            "[Hooks::ADD_JAVASCRIPT]['dockerinventory'][] = 'js/dockerinventory-a11y.js'",
            $setup
        );
    }

    /** @return array<string, array{string}> */
    public static function scriptFeatures(): array
    {
        return [
            'erreur sous le champ' => ["setAttribute('aria-invalid', 'true')"],
            'aide du champ'        => ["setAttribute('aria-describedby', ids.join(' '))"],
            'tableau au clavier'   => ["box.setAttribute('tabindex', '0')"],
            'infobulle au clavier' => ["event.key === 'Escape'"],
            'onglets du plugin'    => ['[id^="tab-GlpiPlugin_Dockerinventory_"]'],
            'infobulle au survol'  => ["String(tooltip._config.trigger).includes('focus')"],
            'infobulle Bootstrap'  => ["node.getAttribute('data-bs-original-title')"],
        ];
    }

    #[DataProvider('scriptFeatures')]
    public function testCommonScriptKeepsItsFeatures(string $code): void
    {
        self::assertStringContainsString($code, self::read('public/js/dockerinventory-a11y.js'));
    }

    public function testCommonSheetHasNoFixedColor(): void
    {
        $css = (string) preg_replace('#/\*.*?\*/#s', '', self::read('public/css/dockerinventory-a11y.css'));

        self::assertDoesNotMatchRegularExpression('/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(/', $css);
        self::assertStringContainsString(':focus-visible', $css);
        self::assertStringContainsString('min-height: 24px', $css);
        self::assertMatchesRegularExpression('/\.table-responsive \{\s*position: relative;/', $css);
    }

    public function testSubScreensNameTheirOwnHeading(): void
    {
        self::assertStringContainsString('subtabs|default([])', self::read('templates/_section_nav.html.twig'));
    }

    private static function read(string $path): string
    {
        return (string) file_get_contents(self::ROOT . '/' . $path);
    }

    /**
     * Extraits en défaut : ceux du motif, que le filtre éventuel retient.
     *
     * @param (callable(string): bool)|null $isWrong
     * @return list<string>
     */
    private static function offenders(string $pattern, ?callable $isWrong = null): array
    {
        $found = [];
        foreach (self::screens() as $path => $source) {
            preg_match_all($pattern, $source, $matches);
            foreach ($matches[0] as $extract) {
                if ($isWrong === null || $isWrong($extract)) {
                    $found[] = basename($path) . ' : ' . $extract;
                }
            }
        }

        return $found;
    }

    /**
     * Gabarits affichés à l'écran, sans les commentaires Twig.
     *
     * @return array<string, string>
     */
    private static function screens(): array
    {
        $files = [];
        $directory = new \RecursiveDirectoryIterator(self::ROOT . '/templates', \FilesystemIterator::SKIP_DOTS);
        foreach (new \RecursiveIteratorIterator($directory) as $file) {
            $path = str_replace('\\', '/', (string) $file);
            if (str_ends_with($path, '.twig') && !str_contains($path, '/pdf/')) {
                $files[$path] = (string) preg_replace('/\{#.*?#\}/s', '', (string) file_get_contents($path));
            }
        }

        return $files;
    }
}

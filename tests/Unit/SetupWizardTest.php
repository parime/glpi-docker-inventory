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

use GlpiPlugin\Dockerinventory\SetupWizard;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Assistant de première configuration (#180, composant commun parime/glpi-plugin-template#37), sans
 * GLPI : étapes déclarées, états calculés (dont « En erreur »), « Passer » et « Terminer »,
 * ouverture automatique, clés et actions refusées. Le stockage est injecté : l'assistant n'écrit
 * jamais que ses deux clés. Assertions sur des clés et des états, jamais sur des libellés traduits.
 */
final class SetupWizardTest extends TestCase
{
    /** @var array<string, array<string, string>> */
    private array $stored = [];

    private string $engineState = SetupWizard::STATE_TODO;

    private function wizard(): SetupWizard
    {
        return (new SetupWizard(
            'plugin:dockerinventory',
            fn (string $context): array => $this->stored[$context] ?? [],
            function (string $context, array $values): void {
                $this->stored[$context] = $values + ($this->stored[$context] ?? []);
            },
        ))
            ->addStep(
                'engines',
                'Engines',
                'Connect one.',
                fn (): string => $this->engineState,
                '/plugins/dockerinventory/front/config.php?wizard=1',
                'Path',
            )
            ->addStep(
                'lifecycle',
                'Lifecycle',
                'Optional.',
                fn (): string => SetupWizard::STATE_OPTIONAL,
                '/plugins/dockerinventory/front/config.php?tab=lifecycle&wizard=1',
                'Path',
            )
            ->addStep(
                'tasks',
                'Tasks',
                'Cron.',
                fn (): string => SetupWizard::STATE_TODO,
                '/front/crontask.php',
                'Path',
            );
    }

    public function testStepsKeepTheirDeclarationOrderAndComputedState(): void
    {
        $steps = $this->wizard()->steps();

        $this->assertSame(['engines', 'lifecycle', 'tasks'], array_column($steps, 'key'));
        $this->assertSame(['todo', 'optional', 'todo'], array_column($steps, 'state'));
        $this->assertSame([false, false, false], array_column($steps, 'skipped'));
        $this->assertSame(
            ['done' => 0, 'total' => 3, 'remaining' => 2, 'errors' => 0],
            $this->wizard()->progress()
        );
    }

    public function testStateFollowsTheConfigurationAtEachDisplay(): void
    {
        $wizard = $this->wizard();
        $this->engineState = SetupWizard::STATE_ERROR;
        $this->assertSame(['done' => 0, 'total' => 3, 'remaining' => 2, 'errors' => 1], $wizard->progress());

        $this->engineState = SetupWizard::STATE_DONE;
        $this->assertSame(['done' => 1, 'total' => 3, 'remaining' => 1, 'errors' => 0], $wizard->progress());
    }

    public function testSkipOnlyAppliesToStepsToDo(): void
    {
        $wizard = $this->wizard();
        $wizard->handle('skip', 'engines');
        $wizard->handle('skip', 'engines');

        $this->assertSame('["engines"]', $this->stored['plugin:dockerinventory'][SetupWizard::KEY_SKIPPED]);
        $this->assertTrue($wizard->steps()[0]['skipped']);
        $this->assertSame(1, $wizard->progress()['remaining']);

        // Une étape en erreur n'est jamais montrée comme passée : elle reste à corriger.
        $this->engineState = SetupWizard::STATE_ERROR;
        $this->assertFalse($wizard->steps()[0]['skipped']);
        $this->assertSame(2, $wizard->progress()['remaining']);

        // Une étape faite non plus.
        $this->engineState = SetupWizard::STATE_DONE;
        $this->assertFalse($wizard->steps()[0]['skipped']);

        $this->engineState = SetupWizard::STATE_TODO;
        $wizard->handle('unskip', 'engines');
        $this->assertFalse($wizard->steps()[0]['skipped']);
        $this->assertSame('[]', $this->stored['plugin:dockerinventory'][SetupWizard::KEY_SKIPPED]);
    }

    public function testFinishAndReopenOnlyWriteTheWizardState(): void
    {
        $wizard = $this->wizard();
        $this->assertFalse($wizard->isFinished());

        $wizard->handle('finish');
        $this->assertTrue($wizard->isFinished());
        $wizard->handle('reopen');
        $this->assertFalse($wizard->isFinished());

        $this->assertSame([SetupWizard::KEY_FINISHED], array_keys($this->stored['plugin:dockerinventory']));
    }

    public function testUnreadableStoredStateIsIgnored(): void
    {
        $this->stored['plugin:dockerinventory'] = [
            SetupWizard::KEY_SKIPPED  => '{oops',
            SetupWizard::KEY_FINISHED => 'x',
        ];

        $this->assertSame([false, false, false], array_column($this->wizard()->steps(), 'skipped'));
        $this->assertFalse($this->wizard()->isFinished());
    }

    public function testOpensAutomaticallyOncePerSessionWhileSomethingRemains(): void
    {
        $session = [];
        $this->assertTrue($this->wizard()->shouldOpenAutomatically($session));
        $this->assertTrue($session[SetupWizard::SESSION_OPENED]);
        $this->assertFalse($this->wizard()->shouldOpenAutomatically($session));
    }

    public function testDoesNotOpenAutomaticallyOnceFinishedOrComplete(): void
    {
        $wizard = $this->wizard();
        $wizard->handle('finish');
        $session = [];
        $this->assertFalse($wizard->shouldOpenAutomatically($session));

        $wizard->handle('reopen');
        $wizard->handle('skip', 'engines');
        $wizard->handle('skip', 'tasks');
        $session = [];
        $this->assertFalse($wizard->shouldOpenAutomatically($session));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function refusedActions(): iterable
    {
        yield 'action inconnue' => ['delete', ''];
        yield 'étape inconnue' => ['skip', 'inconnue'];
        yield 'étape vide' => ['unskip', ''];
    }

    #[DataProvider('refusedActions')]
    public function testUnknownActionOrStepIsRefusedWithoutWriting(string $action, string $step): void
    {
        try {
            $this->wizard()->handle($action, $step);
            $this->fail('Action acceptée');
        } catch (InvalidArgumentException) {
            $this->assertSame([], $this->stored);
        }
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function refusedDeclarations(): iterable
    {
        yield 'clé invalide' => ['Engines!', '/front/config.php'];
        yield 'clé en double' => ['engines', '/front/config.php'];
        yield 'adresse extérieure' => ['other', 'https://exemple.test/'];
        yield 'adresse sans protocole' => ['other', '//exemple.test/'];
        yield 'javascript' => ['other', 'javascript:alert(1)'];
    }

    #[DataProvider('refusedDeclarations')]
    public function testInvalidDeclarationIsRefused(string $key, string $url): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->wizard()->addStep($key, 'T', 'D', fn (): string => SetupWizard::STATE_TODO, $url, 'P');
    }

    public function testInvalidComputedStateIsRefused(): void
    {
        $this->engineState = 'maybe';
        $this->expectException(InvalidArgumentException::class);
        $this->wizard()->steps();
    }

    /**
     * @return iterable<string, array{list<int>, string, string}>
     */
    public static function connectionCases(): iterable
    {
        yield 'aucune connexion, indispensable' => [[], SetupWizard::STATE_TODO, SetupWizard::STATE_TODO];
        yield 'aucune connexion, facultative' => [[], SetupWizard::STATE_OPTIONAL, SetupWizard::STATE_OPTIONAL];
        yield 'jamais lue' => [[0], SetupWizard::STATE_OPTIONAL, SetupWizard::STATE_TODO];
        yield 'lecture réussie' => [[1], SetupWizard::STATE_TODO, SetupWizard::STATE_DONE];
        yield 'lecture partielle' => [[2], SetupWizard::STATE_TODO, SetupWizard::STATE_DONE];
        yield 'lecture en échec' => [[3], SetupWizard::STATE_TODO, SetupWizard::STATE_ERROR];
        yield 'une réussie, une en échec' => [[3, 1], SetupWizard::STATE_TODO, SetupWizard::STATE_DONE];
        yield 'une jamais lue, une en échec' => [[0, 3], SetupWizard::STATE_TODO, SetupWizard::STATE_ERROR];
        yield 'avertissement seul' => [[4], SetupWizard::STATE_TODO, SetupWizard::STATE_TODO];
    }

    /** @param list<int> $statuses */
    #[DataProvider('connectionCases')]
    public function testConnectionsState(array $statuses, string $none, string $expected): void
    {
        $this->assertSame($expected, SetupWizard::connectionsState($statuses, $none));
    }

    /**
     * @return iterable<string, array{list<array{state: int, lastrun: ?string}>, string}>
     */
    public static function taskCases(): iterable
    {
        $now = '2026-12-27 12:00:00';
        yield 'aucune tâche' => [[], SetupWizard::STATE_TODO];
        yield 'désactivée' => [[['state' => 0, 'lastrun' => $now]], SetupWizard::STATE_TODO];
        yield 'jamais lancée' => [[['state' => 1, 'lastrun' => null]], SetupWizard::STATE_TODO];
        yield 'lancée il y a une heure' => [
            [['state' => 1, 'lastrun' => '2026-12-27 11:00:00']],
            SetupWizard::STATE_DONE,
        ];
        yield 'arrêtée depuis deux jours' => [
            [['state' => 1, 'lastrun' => '2026-12-25 11:00:00']],
            SetupWizard::STATE_ERROR,
        ];
        yield 'une en retard, une désactivée' => [
            [['state' => 1, 'lastrun' => '2026-12-25 11:00:00'], ['state' => 0, 'lastrun' => null]],
            SetupWizard::STATE_TODO,
        ];
    }

    /** @param list<array{state: int, lastrun: ?string}> $tasks */
    #[DataProvider('taskCases')]
    public function testTasksState(array $tasks, string $expected): void
    {
        $this->assertSame($expected, SetupWizard::tasksState($tasks, '2026-12-27 12:00:00'));
    }
}

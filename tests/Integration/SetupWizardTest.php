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

use Glpi\Exception\RedirectException;
use GlpiPlugin\Dockerinventory\Certificate;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Install\Installer;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\SetupWizard;
use PHPUnit\Framework\TestCase;

/**
 * Assistant de première configuration (#180) dans un vrai GLPI : états calculés depuis la
 * configuration réelle (connexions des entités actives seulement, tâches planifiées, réglages),
 * étape masquée sans son droit, onglet de la page de configuration, ouverture automatique, retour
 * depuis les onglets, aucun réglage modifié, état retiré à la désinstallation. Assertions sur des
 * clés, des états et des marqueurs, jamais sur des libellés traduits (CI en anglais, instance de
 * développement en français).
 */
final class SetupWizardTest extends TestCase
{
    private const STEPS = [
        'engines', 'registries', 'tasks', 'rights', 'lifecycle', 'exploits', 'certificates', 'notifications',
    ];

    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    /** @var list<int> */
    private array $connections = [];

    /** @var array<string, mixed> */
    private array $profile = [];

    /** @var array<string, string> */
    private array $settings = [];

    /** @var array<int, array{state: int, lastrun: ?string}> État d'origine des tâches modifiées. */
    private array $tasks = [];

    /** Session de connexion enregistrée par le test (GLPI 12), supprimée au tearDown. */
    private ?string $trackedSession = null;

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->trackSession();
        $this->profile = $_SESSION['glpiactiveprofile'];
        $this->settings = \Config::getConfigurationValues(Settings::CONTEXT);
        $entity = new \Entity();
        $this->entityA = (int) $entity->add(['name' => 'PHPUnit assistant A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) $entity->add(['name' => 'PHPUnit assistant B ' . $this->suffix, 'entities_id' => 0]);
        $this->assertGreaterThan(0, $this->entityA);
        $this->assertGreaterThan(0, $this->entityB);
        // Entité A seule, vide : aucune connexion visible au départ.
        \Session::changeActiveEntities($this->entityA, false);
    }

    protected function tearDown(): void
    {
        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        $_GET = $_POST = $_REQUEST = [];
        foreach ($this->connections as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        $cron = new \CronTask();
        foreach ($this->tasks as $id => $fields) {
            $cron->update(['id' => $id] + $fields);
        }
        (new \Entity())->delete(['id' => $this->entityA], true);
        (new \Entity())->delete(['id' => $this->entityB], true);
        // Réglages et état de l'assistant remis comme avant le test.
        SetupWizard::uninstall();
        \Config::setConfigurationValues(Settings::CONTEXT, $this->settings);
        unset($_SESSION[SetupWizard::SESSION_OPENED]);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    /**
     * GLPI 12 n'accepte une session que si elle figure dans glpi_users_sessions (voir
     * AccessControlTest) ; sans effet sur GLPI 11.
     */
    private function trackSession(): void
    {
        global $DB;

        $uid = $_SESSION['login_session_uid'] ?? null;
        if (
            !is_string($uid) || !$DB->tableExists('glpi_users_sessions')
            || countElementsInTable('glpi_users_sessions', ['login_session_uid' => $uid]) > 0
        ) {
            return;
        }
        $DB->insert('glpi_users_sessions', [
            'users_id'          => (int) \Session::getLoginUserID(),
            'login_session_uid' => $uid,
            'session_file'      => 'sess_' . session_id(),
            'ip_address'        => '::1',
            'user_agent'        => 'PHPUnit',
            'auth_type'         => \Auth::DB_GLPI,
            'created_at'        => \Session::getCurrentTime(),
            'last_activity_at'  => \Session::getCurrentTime(),
        ]);
        $this->trackedSession = $uid;
    }

    private function untrackSession(): void
    {
        global $DB;

        if ($this->trackedSession !== null) {
            $DB->delete('glpi_users_sessions', ['login_session_uid' => $this->trackedSession]);
            $this->trackedSession = null;
        }
    }

    /**
     * Ouvre la page de configuration comme GLPI la sert et renvoie le HTML produit.
     *
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function open(array $get = [], array $post = []): string
    {
        $_GET = $get;
        $_POST = $post;
        $_REQUEST = $post + $get;
        $level = ob_get_level();
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/front/config.php');
        } finally {
            $output = '';
            while (ob_get_level() > $level) {
                $output = (string) ob_get_clean() . $output;
            }
            $_GET = $_POST = $_REQUEST = [];
        }

        return $output;
    }

    /**
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function redirectionOf(array $get = [], array $post = []): ?string
    {
        try {
            $this->open($get, $post);
        } catch (RedirectException $e) {
            return $e->getResponse()->getTargetUrl();
        }

        return null;
    }

    /** @return array<string, string> État de chaque étape visible, par clé. */
    private function states(): array
    {
        $steps = SetupWizard::forPlugin()->steps();

        return array_combine(array_column($steps, 'key'), array_column($steps, 'state'));
    }

    private function addConnection(int $entity, string $type, int $status): int
    {
        global $DB;

        $input = [
            'name'        => $type . '-' . $this->suffix . '-' . count($this->connections),
            'type'        => $type,
            'entities_id' => $entity,
            'url'         => 'https://' . $type . '-' . count($this->connections) . '.exemple.test',
            'api_key'     => 'cle_fictive_' . $type,
        ];
        $id = (int) (new Connection())->add($input);
        $this->assertGreaterThan(0, $id);
        $this->connections[] = $id;
        // État de la dernière lecture : écrit par l'import, jamais par le formulaire.
        $DB->update(Connection::getTable(), ['last_import_status' => $status], ['id' => $id]);

        return $id;
    }

    /** Met les tâches de lecture dans l'état donné (état d'origine remis au tearDown). */
    private function setImportTasks(int $state, ?string $lastrun): void
    {
        $cron = new \CronTask();
        foreach (SetupWizard::IMPORT_TASKS as $name) {
            $this->assertTrue($cron->getFromDBbyName(Connection::class, $name), $name);
            $id = (int) $cron->getID();
            $this->tasks[$id] ??= ['state' => (int) $cron->fields['state'], 'lastrun' => $cron->fields['lastrun']];
            $this->assertTrue($cron->update(['id' => $id, 'state' => $state, 'lastrun' => $lastrun]));
        }
    }

    private function setTask(string $itemtype, string $name, int $state): void
    {
        $cron = new \CronTask();
        $this->assertTrue($cron->getFromDBbyName($itemtype, $name), $name);
        $id = (int) $cron->getID();
        $this->tasks[$id] ??= ['state' => (int) $cron->fields['state'], 'lastrun' => $cron->fields['lastrun']];
        $this->assertTrue($cron->update(['id' => $id, 'state' => $state]));
    }

    public function testDeclaredValuesMatchConnectionAndInstaller(): void
    {
        $this->assertSame(
            [
                Connection::TYPE_PORTAINER, Connection::TYPE_DOCKER, Connection::TYPE_KUBERNETES,
                Connection::TYPE_AGENT, Connection::TYPE_PROXMOX,
            ],
            SetupWizard::ENGINE_TYPES
        );
        $this->assertSame([...Connection::REGISTRY_TYPES, Connection::TYPE_WUD], SetupWizard::REGISTRY_TYPES);
        $this->assertSame([
            Connection::TYPE_PORTAINER  => Installer::CRON_NAME,
            Connection::TYPE_DOCKER     => Installer::CRON_DOCKER,
            Connection::TYPE_KUBERNETES => Installer::CRON_KUBERNETES,
            Connection::TYPE_AGENT      => Installer::CRON_AGENT,
            Connection::TYPE_PROXMOX    => Installer::CRON_PROXMOX,
            Connection::TYPE_WUD        => Installer::CRON_WUD,
            Connection::TYPE_HARBOR     => Installer::CRON_HARBOR,
            Connection::TYPE_GITLAB     => Installer::CRON_REGISTRY,
            Connection::TYPE_GHCR       => Installer::CRON_REGISTRY,
            Connection::TYPE_FALCO      => Installer::CRON_FALCO,
        ], SetupWizard::IMPORT_TASKS);
        $this->assertSame(Connection::SUCCESS_STATUSES, SetupWizard::IMPORT_SUCCESS);
        $this->assertSame(Connection::STATUS_ERROR, SetupWizard::IMPORT_ERROR);
        $this->assertSame(\CronTask::STATE_DISABLE, SetupWizard::TASK_DISABLED);
        // Écran de la page de configuration, hors de la barre d'onglets (charte : une seule ligne).
        $this->assertSame(ConfigPage::TAB_SETUP, ConfigPage::tab(ConfigPage::TAB_SETUP));
        $this->assertNotContains(ConfigPage::TAB_SETUP, ConfigPage::TABS);
    }

    public function testAdministratorSeesEveryStepWithADirectLink(): void
    {
        global $CFG_GLPI;

        $steps = SetupWizard::forPlugin()->steps();
        $this->assertSame(self::STEPS, array_column($steps, 'key'));
        foreach ($steps as $step) {
            $this->assertContains($step['state'], SetupWizard::STATES, $step['key']);
            $this->assertStringStartsWith($CFG_GLPI['root_doc'] . '/', $step['url'], $step['key']);
            $this->assertNotSame('', $step['path'], $step['key']);
            if (str_contains($step['url'], '/plugins/dockerinventory/front/config.php')) {
                // Les onglets ouverts depuis l'assistant y ramènent.
                $this->assertStringContainsString('wizard=1', $step['url'], $step['key']);
            }
        }
    }

    public function testRightsStepNeedsTheRightToReadProfiles(): void
    {
        $_SESSION['glpiactiveprofile']['profile'] = 0;
        $this->assertNotContains('rights', array_keys($this->states()));
        $_SESSION['glpiactiveprofile']['profile'] = READ;
        $this->assertContains('rights', array_keys($this->states()));
    }

    public function testEngineStepFollowsConnectionsOfActiveEntitiesOnly(): void
    {
        // Lecture réussie dans l'entité B, invisible depuis l'entité A : rien n'est fait dans A.
        $this->addConnection($this->entityB, Connection::TYPE_PORTAINER, Connection::STATUS_OK);
        $this->assertSame(SetupWizard::STATE_TODO, $this->states()['engines']);
        $this->assertSame(SetupWizard::STATE_OPTIONAL, $this->states()['registries']);

        $id = $this->addConnection($this->entityA, Connection::TYPE_KUBERNETES, Connection::STATUS_NEVER);
        $this->assertSame(SetupWizard::STATE_TODO, $this->states()['engines']);

        global $DB;
        $DB->update(Connection::getTable(), ['last_import_status' => Connection::STATUS_ERROR], ['id' => $id]);
        $this->assertSame(SetupWizard::STATE_ERROR, $this->states()['engines']);
        $this->assertSame(1, SetupWizard::forPlugin()->progress()['errors']);

        $DB->update(Connection::getTable(), ['last_import_status' => Connection::STATUS_PARTIAL], ['id' => $id]);
        $this->assertSame(SetupWizard::STATE_DONE, $this->states()['engines']);

        // Une connexion désactivée ne compte pas.
        $DB->update(Connection::getTable(), ['is_active' => 0], ['id' => $id]);
        $this->assertSame(SetupWizard::STATE_TODO, $this->states()['engines']);

        // Depuis l'entité B, sa lecture réussie compte.
        \Session::changeActiveEntities($this->entityB, false);
        $this->assertSame(SetupWizard::STATE_DONE, $this->states()['engines']);
    }

    public function testTasksStepFollowsTheScheduledTasks(): void
    {
        $now = (string) $_SESSION['glpi_currenttime'];
        $this->setImportTasks(\CronTask::STATE_DISABLE, $now);
        $this->assertSame(SetupWizard::STATE_TODO, $this->states()['tasks']);

        $this->setImportTasks(\CronTask::STATE_WAITING, null);
        $this->assertSame(SetupWizard::STATE_TODO, $this->states()['tasks']);

        $this->setImportTasks(\CronTask::STATE_WAITING, $now);
        $this->assertSame(SetupWizard::STATE_DONE, $this->states()['tasks']);

        // Cron de GLPI arrêté : aucune lecture depuis trois jours.
        $this->setImportTasks(\CronTask::STATE_WAITING, date('Y-m-d H:i:s', strtotime($now) - 3 * 86400));
        $this->assertSame(SetupWizard::STATE_ERROR, $this->states()['tasks']);
    }

    public function testOptionalStepsFollowTheSettings(): void
    {
        Settings::save(false, Settings::DEFAULT_WARNING_DAYS);
        $this->setTask(ExploitSignal::class, ExploitSignal::CRON_NAME, \CronTask::STATE_DISABLE);
        $this->setTask(Certificate::class, Certificate::CRON_NAME, \CronTask::STATE_DISABLE);
        $states = $this->states();
        $this->assertSame(SetupWizard::STATE_OPTIONAL, $states['lifecycle']);
        $this->assertSame(SetupWizard::STATE_OPTIONAL, $states['exploits']);
        $this->assertSame(SetupWizard::STATE_OPTIONAL, $states['certificates']);

        Settings::save(true, Settings::DEFAULT_WARNING_DAYS);
        $this->setTask(ExploitSignal::class, ExploitSignal::CRON_NAME, \CronTask::STATE_WAITING);
        $this->setTask(Certificate::class, Certificate::CRON_NAME, \CronTask::STATE_WAITING);
        $states = $this->states();
        $this->assertSame(SetupWizard::STATE_DONE, $states['lifecycle']);
        $this->assertSame(SetupWizard::STATE_DONE, $states['exploits']);
        $this->assertSame(SetupWizard::STATE_DONE, $states['certificates']);
    }

    public function testActionsOnlyWriteTheWizardStateThenUninstallRemovesIt(): void
    {
        $keys = [SetupWizard::KEY_FINISHED, SetupWizard::KEY_SKIPPED];
        $before = array_diff_key(\Config::getConfigurationValues(Settings::CONTEXT), array_flip($keys));

        $wizard = SetupWizard::forPlugin();
        $wizard->handle('skip', 'engines');
        $wizard->handle('finish');
        $this->assertTrue($wizard->isFinished());
        $after = \Config::getConfigurationValues(Settings::CONTEXT);
        $this->assertSame($before, array_diff_key($after, array_flip($keys)));
        $this->assertSame('1', $after[SetupWizard::KEY_FINISHED]);

        SetupWizard::uninstall();
        $this->assertSame([], \Config::getConfigurationValues(Settings::CONTEXT, $keys));
    }

    public function testSetupTabListsEveryStepWithItsStateAndProtectedActions(): void
    {
        SetupWizard::uninstall();
        $html = $this->open(['tab' => ConfigPage::TAB_SETUP]);

        $this->assertStringContainsString('dockerinventory-setup-steps', $html);
        foreach ($this->states() as $key => $state) {
            $this->assertStringContainsString('data-step="' . $key . '"', $html);
            $this->assertStringContainsString('data-state="' . $state . '"', $html);
        }
        $this->assertStringContainsString('name="_glpi_csrf_token"', $html);
        $this->assertStringContainsString('name="setup_wizard_action" value="skip"', $html);
        $this->assertStringContainsString('name="setup_wizard_action" value="finish"', $html);
        // Onglet vu : la page ne rouvrira plus l'assistant seule dans cette session.
        $this->assertTrue($_SESSION[SetupWizard::SESSION_OPENED]);
    }

    public function testFirstVisitOpensTheAssistantOncePerSession(): void
    {
        SetupWizard::uninstall();
        unset($_SESSION[SetupWizard::SESSION_OPENED]);
        // Entité A vide : la connexion à un moteur reste à faire.
        $this->assertSame(ConfigPage::url(ConfigPage::TAB_SETUP), $this->redirectionOf());
        $this->assertNull($this->redirectionOf());

        // Assistant passé ou terminé : il ne s'ouvre plus seul, l'encadré y ramène.
        SetupWizard::forPlugin()->handle('finish');
        unset($_SESSION[SetupWizard::SESSION_OPENED]);
        $html = $this->open();
        $this->assertStringContainsString('dockerinventory-setup-wizard', $html);
        $this->assertStringContainsString(htmlescape(ConfigPage::url(ConfigPage::TAB_SETUP)), $html);

        // Page ouverte avec des paramètres (recherche des connexions, onglet) : jamais redirigée.
        SetupWizard::forPlugin()->handle('reopen');
        unset($_SESSION[SetupWizard::SESSION_OPENED]);
        $this->assertNull($this->redirectionOf(['tab' => ConfigPage::TAB_REGISTRIES]));
    }

    public function testActionsComeBackToTheRightPlace(): void
    {
        SetupWizard::uninstall();
        $this->assertSame(
            ConfigPage::url(ConfigPage::TAB_SETUP),
            $this->redirectionOf([], ['setup_wizard_action' => 'skip', 'step' => 'engines'])
        );
        $this->assertTrue(SetupWizard::forPlugin()->steps()[0]['skipped']);

        // « Passer l'assistant » ou « Terminer » : retour à la page de configuration.
        $this->assertSame(ConfigPage::url(), $this->redirectionOf([], ['setup_wizard_action' => 'finish']));
        $this->assertTrue(SetupWizard::forPlugin()->isFinished());

        // Action ou étape inconnue : refusée, rien n'est écrit.
        $values = \Config::getConfigurationValues(Settings::CONTEXT);
        $this->redirectionOf([], ['setup_wizard_action' => 'drop', 'step' => 'engines']);
        $this->redirectionOf([], ['setup_wizard_action' => 'skip', 'step' => '../config']);
        $this->assertSame($values, \Config::getConfigurationValues(Settings::CONTEXT));
    }

    public function testOtherTabsShowTheWayBackOnlyFromTheAssistant(): void
    {
        $_SESSION[SetupWizard::SESSION_OPENED] = true;
        $from = $this->open(['tab' => ConfigPage::TAB_CERTIFICATES, 'wizard' => '1']);
        $this->assertStringContainsString('dockerinventory-setup-wizard', $from);
        $this->assertStringContainsString(htmlescape(ConfigPage::url(ConfigPage::TAB_SETUP)), $from);

        $this->assertStringNotContainsString(
            'dockerinventory-setup-wizard',
            $this->open(['tab' => ConfigPage::TAB_CERTIFICATES])
        );
        // Premier onglet : toujours, juste après l'encadré « Version du plugin ».
        $first = $this->open(['tab' => ConfigPage::TAB_CONNECTIONS]);
        $version = strpos($first, 'dockerinventory-plugin-version');
        $wizard = strpos($first, 'dockerinventory-setup-wizard');
        $this->assertNotFalse($version);
        $this->assertNotFalse($wizard);
        $this->assertGreaterThan($version, $wizard);
    }
}

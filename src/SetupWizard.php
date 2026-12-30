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

namespace GlpiPlugin\Dockerinventory;

use InvalidArgumentException;
use Session;

/**
 * Assistant de première configuration (#180), repris du composant commun de
 * parime/glpi-plugin-template (#37, charte section 9 quater) : le plugin déclare ses étapes (clé,
 * titre, explication, calcul de l'état, lien vers le réglage, chemin complet du menu, droit
 * éventuel), le composant gère l'affichage, « Passer », « Terminer » et le retour depuis la page de
 * configuration (paramètre wizard=1). Il ne modifie **aucun réglage** du plugin : il ne garde que
 * son propre état (étapes passées, assistant terminé) dans la configuration du cœur.
 *
 * Ajouts propres à l'Inventaire Docker, comme l'assistant d'AssetSign :
 * - l'état « En erreur » (STATE_ERROR) : une connexion déclarée dont la lecture échoue, une tâche
 *   planifiée qui ne tourne plus ; il compte dans ce qui reste à faire ;
 * - l'ouverture automatique (shouldOpenAutomatically()) à la première visite de la page de
 *   configuration, une fois par session, tant que l'assistant n'est pas terminé.
 * L'assistant est un écran de la page de configuration (front/config.php?tab=setup), pas une page
 * ni un menu de plus.
 */
final class SetupWizard
{
    public const STATE_DONE     = 'done';
    public const STATE_TODO     = 'todo';
    public const STATE_OPTIONAL = 'optional';
    public const STATE_ERROR    = 'error';

    public const STATES = [self::STATE_DONE, self::STATE_TODO, self::STATE_OPTIONAL, self::STATE_ERROR];

    /** État de l'assistant dans le contexte de configuration du plugin (retiré à la désinstallation). */
    public const KEY_FINISHED = 'setup_wizard_finished';
    public const KEY_SKIPPED  = 'setup_wizard_skipped';

    /** Ouverture automatique déjà faite dans cette session (une seule fois par connexion). */
    public const SESSION_OPENED = 'plugin_dockerinventory_setup_wizard_opened';

    /** Actions du formulaire POST de l'onglet. */
    public const ACTIONS = ['skip', 'unskip', 'finish', 'reopen'];

    // Valeurs écrites en clair, sans renvoi aux classes de GLPI (Connection, CronTask) : la classe
    // se charge sans GLPI pour les tests unitaires (analyse SonarQube). Le test d'intégration
    // SetupWizardTest vérifie qu'elles restent égales aux constantes de Connection et d'Installer.

    /** Types de connexion qui fournissent les services inventoriés (moteurs de conteneurs). */
    public const ENGINE_TYPES = ['portainer', 'docker', 'kubernetes', 'glpi_agent', 'proxmox'];

    /** Types de connexion des registres d'images (facultatifs). */
    public const REGISTRY_TYPES = ['harbor', 'gitlab', 'ghcr', 'wud'];

    /** Tâche planifiée qui lit chaque type de connexion (toutes horaires). */
    public const IMPORT_TASKS = [
        'portainer'  => 'portainerimport',
        'docker'     => 'dockerimport',
        'kubernetes' => 'kubernetesimport',
        'glpi_agent' => 'agentimport',
        'proxmox'    => 'proxmoximport',
        'wud'        => 'wudimport',
        'harbor'     => 'harborimport',
        'gitlab'     => 'registrycheck',
        'ghcr'       => 'registrycheck',
        'falco'      => 'falcoimport',
    ];

    /** Lecture réussie, même en partie (Connection::SUCCESS_STATUSES), et lecture en échec. */
    public const IMPORT_SUCCESS = [1, 2];
    public const IMPORT_ERROR = 3;

    /** Tâche planifiée désactivée (CronTask::STATE_DISABLE). */
    public const TASK_DISABLED = 0;

    /** Une tâche horaire qui n'a pas tourné depuis un jour : le cron de GLPI ne passe plus. */
    public const STALE_TASK_SECONDS = 86400;

    /**
     * @var array<string, array{
     *     title: string, description: string, state: \Closure(): string, url: string, path: string,
     *     right: array{0: string, 1: int}|null,
     * }>
     */
    private array $steps = [];

    /**
     * @param \Closure(string): array<string, string> $load   lecture de la configuration (contexte)
     * @param \Closure(string, array<string, string>): void $save   écriture de la configuration
     */
    public function __construct(
        private readonly string $context,
        private readonly \Closure $load,
        private readonly \Closure $save,
    ) {
    }

    /** Assistant du plugin, branché sur la configuration du cœur. */
    public static function forPlugin(): self
    {
        $wizard = new self(
            Lifecycle\Settings::CONTEXT,
            static fn (string $context): array => \Config::getConfigurationValues(
                $context,
                [self::KEY_FINISHED, self::KEY_SKIPPED],
            ),
            static function (string $context, array $values): void {
                \Config::setConfigurationValues($context, $values);
            },
        );
        $back = ['wizard' => '1'];
        $plugin = __('Configuration > Plugins > Inventaire Docker', 'dockerinventory');

        // Chaque lien ouvre l'écran du réglage (charte, section 9 : bouton direct et chemin complet
        // du menu) ; les onglets de la configuration portent wizard=1 pour revenir à l'assistant.
        return $wizard
            ->addStep(
                'engines',
                __('Connecter un moteur de conteneurs', 'dockerinventory'),
                self::sentences(
                    __(
                        'Indispensable : une connexion Portainer, Docker, Kubernetes, Proxmox VE ou agent GLPI.',
                        'dockerinventory'
                    ),
                    __('C’est elle qui fournit les services inventoriés.', 'dockerinventory'),
                    __('Pour Portainer, collez la clé d’API d’un compte en lecture seule.', 'dockerinventory'),
                    __(
                        'Testez-la, puis lisez-la : Parc > Inventaire Docker > Services, bloc Sources.',
                        'dockerinventory'
                    ),
                ),
                static fn (): string => self::connectionsState(
                    self::connectionStatuses(self::ENGINE_TYPES),
                    self::STATE_TODO
                ),
                ConfigPage::url(ConfigPage::TAB_CONNECTIONS, $back),
                $plugin . ' > ' . Connection::getTypeName(2),
            )
            ->addStep(
                'registries',
                __('Relier les registres d’images', 'dockerinventory'),
                self::sentences(
                    __('Facultatif : Harbor ajoute les analyses de vulnérabilités des images.', 'dockerinventory'),
                    __('What’s Up Docker signale les mises à jour disponibles.', 'dockerinventory'),
                    __('Sans eux, l’inventaire des services fonctionne.', 'dockerinventory'),
                ),
                static fn (): string => self::connectionsState(
                    self::connectionStatuses(self::REGISTRY_TYPES),
                    self::STATE_OPTIONAL
                ),
                ConfigPage::url(ConfigPage::TAB_CONNECTIONS, $back),
                $plugin . ' > ' . Connection::getTypeName(2),
            )
            ->addStep(
                'tasks',
                __('Activer les tâches planifiées de lecture', 'dockerinventory'),
                self::sentences(
                    __(
                        'Indispensable : les lectures automatiques sont des actions automatiques de GLPI.',
                        'dockerinventory'
                    ),
                    __('La tâche de chaque type de connexion déclaré doit être active.', 'dockerinventory'),
                    __('Le cron de GLPI doit aussi tourner sur le serveur.', 'dockerinventory'),
                    __('« Ouvrir » mène à la première tâche à régler.', 'dockerinventory'),
                ),
                static fn (): string => self::tasksState(self::importTasks(), (string) $_SESSION['glpi_currenttime']),
                self::tasksUrl(),
                __('Configuration > Actions automatiques', 'dockerinventory'),
            )
            ->addStep(
                'rights',
                __('Donner les droits du plugin aux profils', 'dockerinventory'),
                self::sentences(
                    __('Au départ, seuls les profils qui administrent GLPI voient les services.', 'dockerinventory'),
                    __('Ouvrez le profil des techniciens, onglet Inventaire Docker.', 'dockerinventory'),
                    __('Cochez au moins la lecture des services.', 'dockerinventory'),
                ),
                static fn (): string => self::otherProfilesHaveRights() ? self::STATE_DONE : self::STATE_TODO,
                \Profile::getSearchURL(),
                __('Administration > Profils > (profil) > Inventaire Docker', 'dockerinventory'),
                ['profile', READ],
            )
            ->addStep(
                'lifecycle',
                __('Suivre la fin de support des images', 'dockerinventory'),
                self::sentences(
                    __('Facultatif : signale les images dont la version n’est plus maintenue.', 'dockerinventory'),
                    __(
                        'Activez la source endoflife.date, puis vérifiez les correspondances des images.',
                        'dockerinventory'
                    ),
                ),
                static fn (): string => Lifecycle\Settings::enabled() ? self::STATE_DONE : self::STATE_OPTIONAL,
                ConfigPage::url(ConfigPage::TAB_LIFECYCLE, $back),
                $plugin . ' > ' . LifecycleProduct::getTypeName(2),
            )
            ->addStep(
                'exploits',
                __('Télécharger les catalogues d’exploitation connue', 'dockerinventory'),
                self::sentences(
                    __(
                        'Facultatif : la liste KEV et les scores EPSS repèrent les failles exploitées.',
                        'dockerinventory'
                    ),
                    __(
                        'Le téléchargement quotidien reste désactivé tant que vous ne l’activez pas.',
                        'dockerinventory'
                    ),
                ),
                static fn (): string => self::taskEnabled(ExploitSignal::class, ExploitSignal::CRON_NAME)
                    ? self::STATE_DONE
                    : self::STATE_OPTIONAL,
                ConfigPage::url(ConfigPage::TAB_EXPLOITS, $back),
                $plugin . ' > ' . ExploitSignal::getTypeName(),
            )
            ->addStep(
                'certificates',
                __('Surveiller les certificats TLS', 'dockerinventory'),
                self::sentences(
                    __(
                        'Facultatif : prévient avant l’expiration des certificats des routes d’entrée.',
                        'dockerinventory'
                    ),
                    __('La lecture se connecte aux hôtes des routes : activez-la vous-même.', 'dockerinventory'),
                ),
                static fn (): string => self::taskEnabled(Certificate::class, Certificate::CRON_NAME)
                    ? self::STATE_DONE
                    : self::STATE_OPTIONAL,
                ConfigPage::url(ConfigPage::TAB_CERTIFICATES, $back),
                $plugin . ' > ' . Certificate::getTypeName(2),
            )
            ->addStep(
                'notifications',
                __('Activer les notifications de GLPI', 'dockerinventory'),
                self::sentences(
                    __(
                        'Facultatif : les rappels d’expiration partent par les notifications de GLPI.',
                        'dockerinventory'
                    ),
                    __('Activez les notifications et l’envoi par courriel.', 'dockerinventory'),
                ),
                static fn (): string => self::notificationsEnabled() ? self::STATE_DONE : self::STATE_OPTIONAL,
                self::rootDoc() . '/front/setup.notification.php',
                __('Configuration > Notifications', 'dockerinventory'),
                ['config', UPDATE],
            );
    }

    /** Explication d'une étape : deux à quatre phrases traduites une à une. */
    private static function sentences(string ...$sentences): string
    {
        return implode(' ', $sentences);
    }

    /** Racine des adresses de GLPI (vide quand GLPI est servi à la racine du site). */
    public static function rootDoc(): string
    {
        global $CFG_GLPI;

        return (string) ($CFG_GLPI['root_doc'] ?? '');
    }

    /**
     * Déclare une étape. Le lien est un chemin de GLPI (« /… »), jamais une adresse extérieure.
     *
     * @param \Closure(): string        $state STATE_DONE, STATE_TODO, STATE_OPTIONAL ou STATE_ERROR
     * @param array{0: string, 1: int}|null $right droit nécessaire pour voir l'étape
     */
    public function addStep(
        string $key,
        string $title,
        string $description,
        \Closure $state,
        string $url,
        string $path,
        ?array $right = null,
    ): self {
        if (preg_match('/^[a-z0-9_]+$/', $key) !== 1 || isset($this->steps[$key])) {
            throw new InvalidArgumentException(sprintf('Invalid or duplicate step key "%s".', $key));
        }
        if (!str_starts_with($url, '/') || str_starts_with($url, '//')) {
            throw new InvalidArgumentException(sprintf('Step "%s" must link to a GLPI page.', $key));
        }
        $this->steps[$key] = [
            'title'       => $title,
            'description' => $description,
            'state'       => $state,
            'url'         => $url,
            'path'        => $path,
            'right'       => $right,
        ];

        return $this;
    }

    /**
     * Étapes visibles avec le profil actif, leur état calculé et le choix « Passer ».
     *
     * @return list<array{
     *     key: string, title: string, description: string, state: string, skipped: bool, url: string,
     *     path: string,
     * }>
     */
    public function steps(): array
    {
        $skipped = $this->skipped();
        $steps = [];
        foreach ($this->steps as $key => $step) {
            if ($step['right'] !== null && !Session::haveRight($step['right'][0], $step['right'][1])) {
                continue;
            }
            $state = ($step['state'])();
            if (!in_array($state, self::STATES, true)) {
                throw new InvalidArgumentException(sprintf('Invalid state "%s" for step "%s".', $state, $key));
            }
            $steps[] = [
                'key'         => $key,
                'title'       => $step['title'],
                'description' => $step['description'],
                'state'       => $state,
                // Seule une étape « À faire » se passe : une erreur reste visible jusqu'à sa correction.
                'skipped'     => $state === self::STATE_TODO && in_array($key, $skipped, true),
                'url'         => $step['url'],
                'path'        => $step['path'],
            ];
        }

        return $steps;
    }

    /**
     * Avancement : étapes faites, étapes encore à faire (à faire non passées, ou en erreur) et
     * étapes en erreur.
     *
     * @param list<array{state: string, skipped: bool}>|null $steps
     * @return array{done: int, total: int, remaining: int, errors: int}
     */
    public function progress(?array $steps = null): array
    {
        $steps ??= $this->steps();
        $done = 0;
        $remaining = 0;
        $errors = 0;
        foreach ($steps as $step) {
            if ($step['state'] === self::STATE_DONE) {
                $done++;
            } elseif ($step['state'] === self::STATE_ERROR) {
                $errors++;
                $remaining++;
            } elseif ($step['state'] === self::STATE_TODO && !$step['skipped']) {
                $remaining++;
            }
        }

        return ['done' => $done, 'total' => count($steps), 'remaining' => $remaining, 'errors' => $errors];
    }

    public function isFinished(): bool
    {
        return ($this->values()[self::KEY_FINISHED] ?? '0') === '1';
    }

    /**
     * Ouverture automatique à la première visite de la page de configuration : une seule fois par
     * session, jamais après « Passer l'assistant » ou « Terminer », ni quand rien ne reste à faire.
     *
     * @param array<string, mixed> $session
     */
    public function shouldOpenAutomatically(array &$session): bool
    {
        if (!empty($session[self::SESSION_OPENED]) || $this->isFinished()) {
            return false;
        }
        $session[self::SESSION_OPENED] = true;

        return $this->progress()['remaining'] > 0;
    }

    /**
     * Action de l'utilisateur (formulaire POST de l'onglet) : skip, unskip, finish, reopen.
     * Une clé d'étape inconnue ou une action inconnue est refusée, sans rien écrire.
     */
    public function handle(string $action, string $step = ''): void
    {
        if (in_array($action, ['skip', 'unskip'], true) && !isset($this->steps[$step])) {
            throw new InvalidArgumentException(sprintf('Unknown step "%s".', $step));
        }
        $skipped = $this->skipped();
        match ($action) {
            'skip'   => $this->writeSkipped([...$skipped, $step]),
            'unskip' => $this->writeSkipped(array_diff($skipped, [$step])),
            'finish' => $this->write(self::KEY_FINISHED, '1'),
            'reopen' => $this->write(self::KEY_FINISHED, '0'),
            default  => throw new InvalidArgumentException(sprintf('Unknown action "%s".', $action)),
        };
    }

    /** État de l'assistant retiré à la désinstallation. */
    public static function uninstall(): void
    {
        \Config::deleteConfigurationValues(Lifecycle\Settings::CONTEXT, [self::KEY_FINISHED, self::KEY_SKIPPED]);
    }

    /**
     * État d'une étape de connexions, d'après l'état de la dernière lecture de chacune : aucune
     * connexion, état par défaut ; une lecture réussie (même en partie), fait ; sinon une lecture en
     * échec, en erreur ; sinon (jamais lue), à faire.
     *
     * @param list<int> $statuses état de la dernière lecture de chaque connexion active
     */
    public static function connectionsState(array $statuses, string $none): string
    {
        if ($statuses === []) {
            return $none;
        }
        if (array_intersect($statuses, self::IMPORT_SUCCESS) !== []) {
            return self::STATE_DONE;
        }

        return in_array(self::IMPORT_ERROR, $statuses, true) ? self::STATE_ERROR : self::STATE_TODO;
    }

    /**
     * État des tâches planifiées de lecture : une tâche désactivée ou jamais lancée, à faire ; une
     * tâche active qui n'a pas tourné depuis un jour (cron de GLPI arrêté), en erreur ; sinon fait.
     *
     * @param list<array{state: int, lastrun: ?string}> $tasks
     */
    public static function tasksState(array $tasks, string $now): string
    {
        if ($tasks === []) {
            return self::STATE_TODO;
        }
        $limit = strtotime($now) - self::STALE_TASK_SECONDS;
        $state = self::STATE_DONE;
        foreach ($tasks as $task) {
            if ($task['state'] === self::TASK_DISABLED || ($task['lastrun'] ?? '') === '') {
                return self::STATE_TODO;
            }
            if (strtotime((string) $task['lastrun']) < $limit) {
                $state = self::STATE_ERROR;
            }
        }

        return $state;
    }

    /**
     * État de la dernière lecture des connexions actives des types donnés, dans les entités actives
     * seulement (aucune donnée d'une autre entité).
     *
     * @param list<string> $types
     * @return list<int>
     */
    private static function connectionStatuses(array $types): array
    {
        global $DB;

        $where = ['is_active' => 1, 'type' => $types]
            + (new \DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true);
        $statuses = [];
        foreach (
            $DB->request([
                'SELECT' => ['last_import_status'],
                'FROM'   => Connection::getTable(),
                'WHERE'  => $where,
            ]) as $row
        ) {
            $statuses[] = (int) $row['last_import_status'];
        }

        return $statuses;
    }

    /**
     * Tâches de lecture des types de connexion déclarés dans les entités actives (toutes, si aucune
     * connexion n'est encore déclarée).
     *
     * @return list<array{id: int, state: int, lastrun: ?string}>
     */
    private static function importTasks(): array
    {
        global $DB;

        $where = ['is_active' => 1]
            + (new \DbUtils())->getEntitiesRestrictCriteria(Connection::getTable(), '', '', true);
        $types = [];
        foreach (
            $DB->request([
                'SELECT'   => ['type'],
                'DISTINCT' => true,
                'FROM'     => Connection::getTable(),
                'WHERE'    => $where,
            ]) as $row
        ) {
            $types[] = (string) $row['type'];
        }
        $names = array_values(array_intersect_key(self::IMPORT_TASKS, array_flip($types)));
        if ($names === []) {
            $names = array_values(self::IMPORT_TASKS);
        }
        $tasks = [];
        $cron = new \CronTask();
        foreach ($names as $name) {
            if ($cron->getFromDBbyName(Connection::class, $name)) {
                $tasks[] = [
                    'id'      => (int) $cron->getID(),
                    'state'   => (int) $cron->fields['state'],
                    'lastrun' => $cron->fields['lastrun'] !== null ? (string) $cron->fields['lastrun'] : null,
                ];
            }
        }

        return $tasks;
    }

    /**
     * Lien de l'étape des tâches : la fiche de la première tâche à régler (désactivée, jamais lancée
     * ou arrêtée), sinon la liste des actions automatiques.
     */
    private static function tasksUrl(): string
    {
        $now = (string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s'));
        foreach (self::importTasks() as $task) {
            if (self::tasksState([$task], $now) !== self::STATE_DONE) {
                return \CronTask::getFormURLWithID($task['id']);
            }
        }

        return \CronTask::getSearchURL();
    }

    /** La tâche planifiée existe-t-elle et est-elle active ? */
    private static function taskEnabled(string $itemtype, string $name): bool
    {
        $cron = new \CronTask();

        return $cron->getFromDBbyName($itemtype, $name)
            && (int) $cron->fields['state'] !== \CronTask::STATE_DISABLE;
    }

    /** Notifications de GLPI et envoi par courriel activés. */
    private static function notificationsEnabled(): bool
    {
        global $CFG_GLPI;

        return !empty($CFG_GLPI['use_notifications']) && !empty($CFG_GLPI['notifications_mailing']);
    }

    /**
     * Un profil qui n'administre pas GLPI (sans droit de modifier la configuration) a-t-il au moins la
     * lecture des services ? Les profils administrateurs la reçoivent à l'installation.
     */
    private static function otherProfilesHaveRights(): bool
    {
        global $DB;

        $admins = [];
        foreach ($DB->request(['FROM' => 'glpi_profilerights', 'WHERE' => ['name' => 'config']]) as $row) {
            if (((int) $row['rights'] & UPDATE) === UPDATE) {
                $admins[] = (int) $row['profiles_id'];
            }
        }
        $criteria = ['name' => Service::RIGHTNAME, 'rights' => ['>', 0]];
        if ($admins !== []) {
            $criteria['NOT'] = ['profiles_id' => $admins];
        }

        return countElementsInTable('glpi_profilerights', $criteria) > 0;
    }

    /** @return list<string> */
    private function skipped(): array
    {
        $decoded = json_decode($this->values()[self::KEY_SKIPPED] ?? '[]', true);

        return is_array($decoded) ? array_values(array_filter($decoded, 'is_string')) : [];
    }

    /** @return array<string, string> */
    private function values(): array
    {
        return ($this->load)($this->context);
    }

    private function write(string $key, string $value): void
    {
        ($this->save)($this->context, [$key => $value]);
    }

    /** @param array<string> $skipped */
    private function writeSkipped(array $skipped): void
    {
        $this->write(self::KEY_SKIPPED, (string) json_encode(array_values(array_unique($skipped))));
    }
}

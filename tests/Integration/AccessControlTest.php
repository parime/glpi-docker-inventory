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

use Appliance;
use Glpi\Exception\RedirectException;
use Glpi\Plugin\Hooks;
use GlpiPlugin\Dockerinventory\AccessReview;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Exposure;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Menu;
use GlpiPlugin\Dockerinventory\PortainerAccess;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\SetupWizard;
use GlpiPlugin\Dockerinventory\VolumeBackup;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * Matrice d'accès des pages du plugin (issues #38 et #43) : chaque page de front/ est ouverte dans
 * le processus de test (comme GLPI la sert), avec un profil sans droit, un profil en lecture seule
 * et un objet d'une autre entité. Un refus est l'exception HTTP 403/404 que GLPI lève dans
 * Session::checkRight() et CommonDBTM::check(). Assertions sur des codes et des marqueurs, jamais
 * sur des libellés traduits (CI en anglais, instance de développement en français).
 *
 * Toute page de front/ doit figurer dans PAGES : le contrôle commun check-security-matrix-coverage.sh
 * le vérifie en CI, testEveryFrontPageIsInTheMatrix() aussi.
 */
final class AccessControlTest extends TestCase
{
    /** Pages du plugin, toutes exercées ci-dessous. */
    private const PAGES = [
        'front/benchmark.form.php',
        'front/config.php',
        'front/connection.form.php',
        'front/connection.php',
        'front/hardening.form.php',
        'front/imagescan.form.php',
        'front/imageversion.php',
        'front/lifecycle.php',
        'front/notificationtargetcertificate.form.php',
        'front/notificationtargetconnection.form.php',
        'front/notificationtargetdigest.form.php',
        'front/nuclei.form.php',
        'front/runtimealert.form.php',
        'front/sbom.form.php',
        'front/service.form.php',
        'front/service.php',
        'front/source.form.php',
        'front/version.php',
        'front/volumebackup.form.php',
    ];

    /** Pages réservées aux administrateurs de la configuration (droit config, UPDATE). */
    private const CONFIG_PAGES = [
        'front/config.php', 'front/connection.form.php', 'front/connection.php', 'front/source.form.php',
    ];

    private string $suffix = '';

    private int $entityA = 0;

    private int $entityB = 0;

    private int $serviceA = 0;

    private int $serviceB = 0;

    private int $applianceB = 0;

    private int $connectionB = 0;

    private int $kubernetesB = 0;

    /** @var array<string, int> Connexions Harbor des entités A et B, par lettre. */
    private array $harbors = [];

    /** @var list<int> */
    private array $versions = [];

    /** @var list<int> */
    private array $artifacts = [];

    /** @var array<string, int> Analyses importées des entités A et B, par lettre (#73). */
    private array $scans = [];

    /** @var array<string, mixed> */
    private array $profile = [];

    /** Session de connexion enregistrée par le test (GLPI 12), supprimée au tearDown. */
    private ?string $trackedSession = null;

    /**
     * GLPI 12 n'accepte une session (Session::checkValidSessionId()) que si elle figure dans
     * glpi_users_sessions, ce qu'il ne fait pas pour la ligne de commande hors environnement de test :
     * la session du test y est enregistrée comme le ferait une connexion web. Sans effet sur GLPI 11.
     * Un refus reste un refus : seule l'expiration de session, sans rapport avec les droits, est évitée.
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

    protected function setUp(): void
    {
        $this->suffix = bin2hex(random_bytes(4));
        $this->trackSession();
        $this->profile = $_SESSION['glpiactiveprofile'];
        $entity = new \Entity();
        $this->entityA = (int) $entity->add(['name' => 'PHPUnit accès A ' . $this->suffix, 'entities_id' => 0]);
        $this->entityB = (int) $entity->add(['name' => 'PHPUnit accès B ' . $this->suffix, 'entities_id' => 0]);
        \Session::changeActiveEntities(0, true);
        $this->applianceB = (int) (new Appliance())->add([
            'name' => 'appliance-b-' . $this->suffix, 'entities_id' => $this->entityB,
        ]);
        $this->serviceA = (int) (new Service())->add([
            'name' => 'service-a-' . $this->suffix, 'service_uid' => 'a-' . $this->suffix,
            'entities_id' => $this->entityA, 'image' => 'nginx', 'ports' => '8443:443/tcp',
            'hardening' => self::hardening(),
        ]);
        $this->serviceB = (int) (new Service())->add([
            'name'          => 'service-b-' . $this->suffix,
            'service_uid'   => 'b-' . $this->suffix,
            'entities_id'   => $this->entityB,
            'appliances_id' => $this->applianceB,
            'image'         => 'nginx',
            'ports'         => '8443:443/tcp',
            'hardening'     => self::hardening(),
        ]);
        $this->connectionB = (int) (new Connection())->add([
            'name'        => 'portainer-b-' . $this->suffix,
            'entities_id' => $this->entityB,
            'url'         => 'https://portainer-b.exemple.test:9443',
            'api_key'     => 'ptr_fictive_cle_acces',
        ]);
        foreach ([$this->entityA => $this->serviceA, $this->entityB => $this->serviceB] as $entity => $service) {
            $letter = $entity === $this->entityA ? 'a' : 'b';
            $this->versions[] = (int) (new ImageVersion())->add([
                'entities_id'                        => $entity,
                'plugin_dockerinventory_services_id' => $service,
                'image'                              => 'image-' . $letter . '-' . $this->suffix,
                'deployed_tag'                       => '1.0.0',
            ]);
            $this->artifacts[] = (int) (new HarborArtifact())->add([
                'entities_id' => $entity,
                'project'     => 'projet-' . $letter . '-' . $this->suffix,
                'repository'  => 'projet-' . $letter . '-' . $this->suffix . '/depot',
                'digest'      => 'sha256:' . str_repeat($letter, 64),
            ]);
        }
        $this->kubernetesB = (int) (new Connection())->add([
            'name'        => 'kubernetes-b-' . $this->suffix,
            'type'        => Connection::TYPE_KUBERNETES,
            'entities_id' => $this->entityB,
            'url'         => 'https://kubernetes-b.exemple.test:6443',
            'api_key'     => 'jeton_fictif_kubernetes',
        ]);
        foreach ([$this->serviceA, $this->serviceB, $this->connectionB, $this->kubernetesB, $this->applianceB] as $id) {
            $this->assertGreaterThan(0, $id);
        }
        foreach (['a' => $this->entityA, 'b' => $this->entityB] as $letter => $entity) {
            $this->harbors[$letter] = (int) (new Connection())->add([
                'name'          => 'harbor-' . $letter . '-' . $this->suffix,
                'type'          => Connection::TYPE_HARBOR,
                'entities_id'   => $entity,
                'url'           => 'https://harbor-' . $letter . '.exemple.test',
                'registry_host' => $this->harborHost($letter),
                'username'      => 'robot$lecture',
                'api_key'       => 'robot_mot_de_passe_fictif',
            ]);
            $this->assertGreaterThan(0, $this->harbors[$letter]);
        }
        foreach (['a' => $this->entityA, 'b' => $this->entityB] as $letter => $entity) {
            $this->scans[$letter] = (int) (new ImageScan())->add([
                'name'        => 'analyse-' . $letter . '-' . $this->suffix,
                'entities_id' => $entity,
                'image'       => 'nginx',
                'image_key'   => 'docker.io/library/nginx',
                'tag'         => $letter . '-' . $this->suffix,
                'scanner'     => 'trivy',
                'critical'    => 1,
                'total'       => 1,
                'findings'    => '[]',
            ]);
            $this->assertGreaterThan(0, $this->scans[$letter]);
        }
        HarborArtifact::resetCache();
    }

    /** Écarts relevés sur les deux services (#71) : socket Docker monté et exécution en root. */
    private static function hardening(): string
    {
        return HardeningMapper::encode([
            ['code' => HardeningMapper::DOCKER_SOCKET, 'detail' => '/var/run/docker.sock'],
            ['code' => HardeningMapper::ROOT_USER, 'detail' => ''],
        ]);
    }

    private function harborHost(string $letter): string
    {
        return 'harbor-' . $letter . '-' . $this->suffix . '.exemple.test';
    }

    protected function tearDown(): void
    {
        $_SESSION['glpiactiveprofile'] = $this->profile;
        \Session::changeActiveEntities(0, true);
        $_GET = $_POST = $_REQUEST = [];
        foreach ($this->versions as $id) {
            (new ImageVersion())->delete(['id' => $id], true);
        }
        foreach ($this->artifacts as $id) {
            (new HarborArtifact())->delete(['id' => $id], true);
        }
        foreach ($this->scans as $id) {
            (new ImageScan())->delete(['id' => $id], true);
        }
        (new Service())->delete(['id' => $this->serviceA], true);
        (new Service())->delete(['id' => $this->serviceB], true);
        (new Connection())->delete(['id' => $this->connectionB], true);
        (new Connection())->delete(['id' => $this->kubernetesB], true);
        foreach ($this->harbors as $id) {
            (new Connection())->delete(['id' => $id], true);
        }
        (new Appliance())->delete(['id' => $this->applianceB], true);
        (new \Entity())->delete(['id' => $this->entityA], true);
        (new \Entity())->delete(['id' => $this->entityB], true);
        HarborArtifact::resetCache();
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->untrackSession();
    }

    /**
     * Ouvre une page du plugin comme GLPI la sert et renvoie le HTML produit.
     *
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function open(string $page, array $get = [], array $post = []): string
    {
        $_GET = $get;
        $_POST = $post;
        $_REQUEST = $post + $get;
        $level = ob_get_level();
        ob_start();
        try {
            (static function (string $file): void {
                include $file;
            })(dirname(__DIR__, 2) . '/' . $page);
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
    private function assertRefused(string $page, array $get = [], array $post = []): void
    {
        try {
            $this->open($page, $get, $post);
        } catch (HttpExceptionInterface $e) {
            $this->assertContains($e->getStatusCode(), [403, 404], $page);

            return;
        }
        $this->fail($page . ' ' . json_encode($get + $post) . ' : page ouverte au lieu d\'être refusée');
    }

    /**
     * Adresse vers laquelle une page redirige (Html::redirect() lève RedirectException).
     *
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    private function redirectionOf(string $page, array $get = [], array $post = []): string
    {
        try {
            $this->open($page, $get, $post);
        } catch (RedirectException $e) {
            return $e->getResponse()->getTargetUrl();
        }
        $this->fail($page . ' : pas de redirection');
    }

    private function setRights(int $service, int $config, int $exception = 0, int $scan = 0, int $backup = 0): void
    {
        $_SESSION['glpiactiveprofile'][Service::RIGHTNAME] = $service;
        $_SESSION['glpiactiveprofile'][Connection::RIGHTNAME] = $config;
        $_SESSION['glpiactiveprofile'][HardeningException::RIGHTNAME] = $exception;
        $_SESSION['glpiactiveprofile'][ImageScan::RIGHTNAME] = $scan;
        $_SESSION['glpiactiveprofile'][VolumeBackup::RIGHTNAME] = $backup;
        // Notifications du cœur : suivent le droit de configuration (cible de notification, #78).
        $_SESSION['glpiactiveprofile']['notification'] = $config;
    }

    /**
     * Adresse générique des cibles de notification (#78, #86) : vers les notifications.
     */
    public function testCertificateNotificationTargetRedirectsToNotifications(): void
    {
        $this->setRights(READ, READ | UPDATE);
        foreach (['certificate', 'connection', 'digest'] as $target) {
            $this->assertSame(
                \Notification::getSearchURL(),
                $this->redirectionOf('front/notificationtarget' . $target . '.form.php')
            );
        }
    }

    /**
     * Sauvegarde déclarée d'un volume (#78) : refusée sans le droit et sur un service d'une autre
     * entité ; enregistrée avec le droit, compteur « sans sauvegarde » recalculé ; supprimée avec le
     * droit de suppression.
     */
    public function testVolumeBackupIsDeclaredThenRemovedWithTheRight(): void
    {
        global $DB;

        foreach ([$this->serviceA, $this->serviceB] as $id) {
            $DB->update(Service::getTable(), ['volumes' => 'base, fichiers'], ['id' => $id]);
            VolumeBackup::refreshService($id);
        }
        $service = new Service();
        $this->assertTrue($service->getFromDB($this->serviceA));
        $this->assertSame(2, (int) $service->fields['volumes_unbacked']);
        $post = [
            'add_backup'                         => 1,
            'plugin_dockerinventory_services_id' => $this->serviceA,
            'volume'                             => 'base',
            'backed_up_by'                       => 'Tâche restic nocturne',
            'date_verified'                      => substr((string) $_SESSION['glpi_currenttime'], 0, 10),
        ];

        // Lecture seule : onglet visible sans formulaire, déclaration refusée.
        \Session::changeActiveEntities($this->entityA, false);
        $this->setRights(READ, 0);
        ob_start();
        try {
            $this->assertTrue(VolumeBackup::displayTabContentForItem($service));
        } finally {
            $tab = (string) ob_get_clean();
        }
        $this->assertStringContainsString('ti-database-export', $tab);
        $this->assertStringNotContainsString('add_backup', $tab);
        $this->assertRefused('front/volumebackup.form.php', [], $post);
        $this->assertSame(0, countElementsInTable(VolumeBackup::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceA,
        ]));

        // Avec le droit : déclarée, compteur recalculé ; volume inconnu, texte vide, date future refusés.
        $this->setRights(READ, 0, 0, 0, CREATE);
        $this->redirectionOf('front/volumebackup.form.php', [], $post);
        $backup = new VolumeBackup();
        $this->assertTrue($backup->getFromDBByCrit(['plugin_dockerinventory_services_id' => $this->serviceA]));
        $this->assertSame($this->entityA, (int) $backup->fields['entities_id']);
        $this->assertTrue($service->getFromDB($this->serviceA));
        $this->assertSame(1, (int) $service->fields['volumes_unbacked']);
        $this->assertNotSame('', VolumeBackup::record($this->serviceA, 'inconnu', 'restic', ''));
        $this->assertNotSame('', VolumeBackup::record($this->serviceA, 'fichiers', '  ', ''));
        $this->assertNotSame('', VolumeBackup::record($this->serviceA, 'fichiers', 'restic', '2999-01-01'));
        $this->assertSame(1, countElementsInTable(VolumeBackup::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceA,
        ]));
        $described = VolumeBackup::describe($service->fields);
        $this->assertSame(1, $described['unbacked']);
        $this->assertSame(['base', 'fichiers'], array_column($described['volumes'], 'name'));
        // Filtre de la liste des services : critère sur l'option de recherche du compteur.
        $this->assertStringContainsString(
            'field%5D=' . VolumeBackup::SEARCH_OPTION,
            VolumeBackup::unbackedSearchURL()
        );
        $overview = VolumeBackup::overview();
        $this->assertSame(1, $overview['services_unbacked']);
        $this->assertSame(['service-a-' . $this->suffix], array_column($overview['services'], 'service'));

        // Autre entité : refusé, rien n'est écrit.
        $this->assertRefused(
            'front/volumebackup.form.php',
            [],
            ['plugin_dockerinventory_services_id' => $this->serviceB] + $post
        );
        $this->assertNotSame('', VolumeBackup::record($this->serviceB, 'base', 'restic', ''));
        $this->assertSame(0, countElementsInTable(VolumeBackup::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceB,
        ]));

        // Suppression : refusée sans le droit, faite avec.
        $this->assertRefused('front/volumebackup.form.php', [], ['purge_backup' => 1, 'id' => $backup->getID()]);
        $this->setRights(READ, 0, 0, 0, CREATE | PURGE);
        $this->redirectionOf('front/volumebackup.form.php', [], ['purge_backup' => 1, 'id' => $backup->getID()]);
        $this->assertFalse($backup->getFromDB($backup->getID()));
        $this->assertTrue($service->getFromDB($this->serviceA));
        $this->assertSame(2, (int) $service->fields['volumes_unbacked']);
    }

    /**
     * Exception demandée sur un service (#71), date de fin valide.
     *
     * @return array<string, mixed>
     */
    private static function exceptionPost(int $serviceId): array
    {
        return [
            'add_exception'                      => 1,
            'plugin_dockerinventory_services_id' => $serviceId,
            'code'                               => HardeningMapper::DOCKER_SOCKET,
            'justification'                      => 'Proxy du socket prévu',
            'date_end'                           => substr((string) $_SESSION['glpi_currenttime'], 0, 10),
        ];
    }

    public function testEveryFrontPageIsInTheMatrix(): void
    {
        $root = dirname(__DIR__, 2);
        $pages = array_map(
            static fn (string $file): string => substr($file, strlen($root) + 1),
            array_merge(glob($root . '/front/*.php') ?: [], glob($root . '/ajax/*.php') ?: [])
        );
        sort($pages);
        $this->assertSame(self::PAGES, $pages);
    }

    /**
     * Chaque page, et chaque action POST, avec ses paramètres.
     *
     * @return iterable<string, array{string, array<string, mixed>, array<string, mixed>}>
     */
    public static function requests(): iterable
    {
        $tabs = [
            '', 'connections', 'registries', 'lifecycle', 'exploits', 'certificates', 'score', 'environments', 'setup',
            'digest', 'sizing', 'licenses', 'inconnu',
        ];
        foreach ($tabs as $tab) {
            yield 'configuration : onglet ' . $tab => ['front/config.php', ['tab' => $tab], []];
        }
        yield 'configuration : registres maîtrisés' => [
            'front/config.php', [], ['save_managed_registries' => 1, 'managed_registries' => 'pirate.exemple.test'],
        ];
        $actions = [
            'save_settings', 'refresh', 'save_mappings', 'save_exploits', 'download_exploits', 'import_exploits',
            'save_version_check', 'save_certificates', 'save_combinations', 'save_score', 'reset_score',
            'save_environments', 'save_digest', 'save_sizing', 'save_licenses',
        ];
        foreach ($actions as $action) {
            yield 'configuration : ' . $action => ['front/config.php', [], [$action => 1, 'enabled' => 1]];
        }
        // Assistant de configuration (#180) : actions de l'onglet, réservées à la configuration.
        foreach (['skip', 'unskip', 'finish', 'reopen'] as $action) {
            yield 'configuration : assistant ' . $action => [
                'front/config.php', [], ['setup_wizard_action' => $action, 'step' => 'engines'],
            ];
        }
        // Âge des images (#91) : seuil enregistré avec les réglages de la fin de support.
        yield 'configuration : seuil d\'âge des images' => [
            'front/config.php', [], ['save_settings' => 1, 'image_max_age' => 1],
        ];
        yield 'ancienne liste des connexions' => ['front/connection.php', [], []];
        yield 'ancienne liste des connexions (POST)' => [
            'front/connection.php', [], ['save_managed_registries' => 1, 'managed_registries' => 'pirate.exemple.test'],
        ];
        yield 'nouvelle connexion' => ['front/connection.form.php', [], []];
        yield 'nouvelle connexion Kubernetes' => ['front/connection.form.php', ['type' => 'kubernetes'], []];
        foreach (['add', 'update', 'purge', 'test', 'import', 'harbor_import', 'registry_check'] as $action) {
            yield 'connexion : ' . $action => ['front/connection.form.php', [], [$action => 1, 'id' => 1]];
        }
        // Lectures manuelles des écrans d'usage (#118).
        yield 'lecture : page' => ['front/source.form.php', [], []];
        $reads = [
            'read', 'harbor_read', 'registry_check', 'eol_refresh', 'download_exploits', 'import_exploits',
            'certificate_read', 'rbac_read', 'trivy_read',
        ];
        foreach ($reads as $action) {
            yield 'lecture : ' . $action => ['front/source.form.php', [], [$action => 1, 'id' => 1]];
        }
        yield 'recherche des versions' => ['front/imageversion.php', [], []];
        yield 'ancienne fin de support' => ['front/lifecycle.php', [], []];
        foreach (['save_settings', 'refresh', 'save_mappings'] as $action) {
            yield 'ancienne fin de support : ' . $action => ['front/lifecycle.php', [], [$action => 1, 'enabled' => 1]];
        }
        yield 'fiche service' => ['front/service.form.php', ['id' => 1], []];
        yield 'liste des services' => ['front/service.php', [], []];
        yield 'page des versions' => ['front/version.php', [], []];
        yield 'images Harbor corrigibles et détail (#92)' => [
            'front/version.php', ['view' => 'harbor', 'fixable' => 1, 'artifact' => 1], [],
        ];
        yield 'page des versions, images anciennes (#91)' => ['front/version.php', ['age' => 'old'], []];
        yield 'images Harbor' => ['front/version.php', ['view' => 'harbor'], []];
        yield 'fin de support' => ['front/version.php', ['view' => 'eol'], []];
        yield 'fin de support, tous les états' => ['front/version.php', ['view' => 'eol', 'eol' => 'all'], []];
        yield 'exposition' => ['front/version.php', ['view' => 'exposure'], []];
        yield 'exposition sur Internet' => ['front/version.php', ['view' => 'exposure', 'filter' => 'internet'], []];
        // Combinaisons à risque (#85).
        yield 'exposition : combinaisons à risque' => [
            'front/version.php', ['view' => 'exposure', 'filter' => 'combination'], [],
        ];
        yield 'configuration à risque' => ['front/version.php', ['view' => 'hardening'], []];
        yield 'configuration à risque critique' => [
            'front/version.php', ['view' => 'hardening', 'filter' => 'critical'], [],
        ];
        // Accès et activité (#90) : revue des droits Kubernetes.
        yield 'accès et activité' => ['front/version.php', ['view' => 'access'], []];
        yield 'accès et activité, tout' => ['front/version.php', ['view' => 'access', 'filter' => 'all'], []];
        // Utilisateurs Portainer (#81), rangé sous Accès et activité.
        yield 'utilisateurs Portainer' => ['front/version.php', ['view' => 'access_portainer'], []];
        yield 'utilisateurs Portainer, tout' => [
            'front/version.php', ['view' => 'access_portainer', 'filter' => 'all'], [],
        ];
        yield 'exceptions : page' => ['front/hardening.form.php', [], []];
        yield 'exceptions : ajout' => ['front/hardening.form.php', [], ['add_exception' => 1, 'code' => 'root_user']];
        yield 'exceptions : suppression' => ['front/hardening.form.php', [], ['purge_exception' => 1, 'id' => 1]];
        yield 'bancs de conformité' => ['front/version.php', ['view' => 'benchmarks'], []];
        yield 'alertes d’exécution' => ['front/version.php', ['view' => 'runtime'], []];
        yield 'alertes d’exécution : page' => ['front/runtimealert.form.php', [], []];
        yield 'alertes d’exécution : ticket' => ['front/runtimealert.form.php', [], ['create_ticket' => 1, 'id' => 1]];
        yield 'licences' => ['front/version.php', ['view' => 'licenses'], []];
        yield 'licences : composants' => ['front/version.php', ['view' => 'licenses', 'id' => 1], []];
        yield 'licences : page' => ['front/sbom.form.php', [], []];
        yield 'licences : import' => ['front/sbom.form.php', [], ['import_sbom' => 1]];
        yield 'licences : suppression' => ['front/sbom.form.php', [], ['purge_sbom' => 1, 'id' => 1]];
        yield 'bancs : page' => ['front/benchmark.form.php', [], []];
        yield 'bancs : import' => ['front/benchmark.form.php', [], ['import_benchmark' => 1, 'target' => 'node:1']];
        yield 'bancs : suppression' => ['front/benchmark.form.php', [], ['purge_benchmark' => 1, 'id' => 1]];
        // Constats Nuclei (#74), rangé sous Exposition.
        yield 'constats Nuclei' => ['front/version.php', ['view' => 'nuclei'], []];
        yield 'constats Nuclei : page' => ['front/nuclei.form.php', [], []];
        yield 'constats Nuclei : import' => ['front/nuclei.form.php', [], ['import_nuclei' => 1]];
        yield 'constats Nuclei : suppression' => ['front/nuclei.form.php', [], ['purge_nuclei' => 1, 'id' => 1]];
        yield 'constats Nuclei : GRC' => ['front/nuclei.form.php', [], ['send_grc' => 1, 'id' => 1]];
        yield 'analyses importées' => ['front/version.php', ['view' => 'scans'], []];
        yield 'analyses importées critiques' => [
            'front/version.php', ['view' => 'scans', 'filter' => 'critical_high'], [],
        ];
        yield 'analyses : page' => ['front/imagescan.form.php', [], []];
        yield 'analyses : import' => ['front/imagescan.form.php', [], ['import_scan' => 1, 'reference' => 'nginx:1']];
        yield 'analyses : suppression' => ['front/imagescan.form.php', [], ['purge_scan' => 1, 'id' => 1]];
        // Sauvegardes déclarées des volumes (#78).
        yield 'cible de notification des certificats' => ['front/notificationtargetcertificate.form.php', [], []];
        yield 'cible de notification des connexions' => ['front/notificationtargetconnection.form.php', [], []];
        yield 'configuration : aperçu du récapitulatif' => [
            'front/config.php', ['tab' => 'digest', 'preview' => '1'], [],
        ];
        yield 'cible de notification du récapitulatif' => ['front/notificationtargetdigest.form.php', [], []];
        yield 'sauvegardes : page' => ['front/volumebackup.form.php', [], []];
        yield 'sauvegardes : déclaration' => [
            'front/volumebackup.form.php', [], ['add_backup' => 1, 'volume' => 'donnees', 'backed_up_by' => 'x'],
        ];
        yield 'sauvegardes : suppression' => ['front/volumebackup.form.php', [], ['purge_backup' => 1, 'id' => 1]];
    }

    /**
     * @param array<string, mixed> $get
     * @param array<string, mixed> $post
     */
    #[DataProvider('requests')]
    public function testProfileWithoutRightIsRefused(string $page, array $get, array $post): void
    {
        $settings = \Config::getConfigurationValues(Settings::CONTEXT);
        $this->setRights(0, 0);
        $this->assertRefused($page, $get, $post);
        // Aucune action n'a eu lieu (réglages de la fin de support inchangés).
        $this->assertSame($settings, \Config::getConfigurationValues(Settings::CONTEXT));
    }

    public function testReadOnlyProfileSeesInventoryButNotConfiguration(): void
    {
        $this->setRights(READ, 0);
        foreach (self::CONFIG_PAGES as $page) {
            $this->assertRefused($page);
        }
        $this->assertRefused('front/connection.form.php', [], ['import' => 1, 'id' => $this->connectionB]);
        $this->assertRefused('front/connection.form.php', [], ['test' => 1, 'id' => $this->kubernetesB]);
        $this->assertRefused('front/connection.form.php', ['type' => 'kubernetes']);
        $this->assertFalse(Connection::canView());
        $this->assertFalse(LifecycleProduct::canView());
        foreach ([...ConfigPage::TABS, ConfigPage::TAB_SCORE, ConfigPage::TAB_ENVIRONMENTS] as $tab) {
            $this->assertRefused('front/config.php', ['tab' => $tab]);
        }
        // Ancien favori de la fin de support : la sous-page de lecture, sans aucune action (#35).
        $settings = \Config::getConfigurationValues(Settings::CONTEXT);
        $this->assertSame(ImageVersion::getEolURL(), $this->redirectionOf('front/lifecycle.php'));
        $this->assertSame(
            ImageVersion::getEolURL(),
            $this->redirectionOf(
                'front/lifecycle.php',
                [],
                ['save_settings' => 1, 'enabled' => 1, 'image_max_age' => 1]
            )
        );
        $this->assertSame($settings, \Config::getConfigurationValues(Settings::CONTEXT));
        // Lectures manuelles (#118) : état des sources visible, sans bouton de lecture.
        $this->assertRefused('front/source.form.php', [], ['read' => 1, 'id' => $this->harbors['a']]);
        $services = $this->open('front/service.php');
        $this->assertStringContainsString('dockerinventory-sources', $services);
        $this->assertStringNotContainsString('source.form.php', $services);
        $this->assertStringNotContainsString('connection.form.php', $services);
        $this->assertStringNotContainsString('harbor_read', $this->open('front/version.php', ['view' => 'harbor']));
        $scans = $this->open('front/version.php', ['view' => 'scans']);
        $this->assertStringNotContainsString('download_exploits', $scans);
        // Une seule entrée de menu ; aucun lien vers la configuration pour ce profil.
        $menu = Menu::getMenuContent();
        $this->assertIsArray($menu);
        $this->assertStringEndsWith('/front/service.php', $menu['page']);
        $eol = $this->open('front/version.php', ['view' => 'eol']);
        $this->assertStringContainsString('ti-calendar-x', $eol);
        $this->assertStringNotContainsString('front/config.php', $eol);
        $this->assertStringNotContainsString('front/config.php', $this->open('front/version.php'));
        $this->assertStringNotContainsString('front/config.php', $this->open('front/version.php', ['view' => 'scans']));

        $this->assertStringContainsString('service-a-' . $this->suffix, $this->open('front/version.php'));
        $this->assertStringContainsString(
            'projet-a-' . $this->suffix,
            $this->open('front/version.php', ['view' => 'harbor', 'artifacts' => 'all'])
        );
        $this->assertStringContainsString(
            'service-a-' . $this->suffix,
            $this->open('front/service.form.php', ['id' => $this->serviceA])
        );
        $this->assertNotSame('', $this->open('front/service.php'));
        $this->assertNotSame('', $this->open('front/imageversion.php'));
        // Exposition (#72) : lecture seule, sans lien vers la configuration.
        $exposure = $this->open('front/version.php', ['view' => 'exposure']);
        $this->assertStringContainsString('service-a-' . $this->suffix, $exposure);
        $this->assertStringContainsString('ti-world-share', $exposure);
        $this->assertStringNotContainsString('front/config.php', $exposure);
        // Configuration à risque (#71) : lecture sans droit sur les exceptions, ni formulaire ni action.
        $hardening = $this->open('front/version.php', ['view' => 'hardening']);
        $this->assertStringContainsString('service-a-' . $this->suffix, $hardening);
        $this->assertStringContainsString('ti-shield-exclamation', $hardening);
        $this->assertStringNotContainsString('add_exception', $hardening);
        $this->assertStringNotContainsString('front/config.php', $hardening);
        $this->assertRefused('front/hardening.form.php', [], self::exceptionPost($this->serviceA));
        $this->assertSame(0, countElementsInTable(HardeningException::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceA,
        ]));
        // Accès et activité (#90) : lecture seule, ni bouton de lecture ni lien vers la configuration.
        $access = $this->open('front/version.php', ['view' => 'access']);
        $this->assertStringContainsString('ti-user-shield', $access);
        $this->assertStringContainsString('dockerinventory-rbac-clusters', $access);
        $this->assertStringNotContainsString('rbac_read', $access);
        $this->assertStringNotContainsString('front/config.php', $access);
        $this->assertStringNotContainsString('connection.form.php', $access);
        $this->assertRefused('front/source.form.php', [], ['rbac_read' => 1, 'id' => $this->kubernetesB]);
        // Utilisateurs Portainer (#81) : même règle, lecture seule sans bouton ni lien de configuration.
        $portainer = $this->open('front/version.php', ['view' => 'access_portainer']);
        $this->assertStringContainsString('ti-users-group', $portainer);
        $this->assertStringContainsString('dockerinventory-portainer-servers', $portainer);
        $this->assertStringContainsString('data-dockerinventory-portainer-limits', $portainer);
        $this->assertStringNotContainsString('rbac_read', $portainer);
        $this->assertStringNotContainsString('front/config.php', $portainer);
        $this->assertStringNotContainsString('connection.form.php', $portainer);
        $this->assertRefused('front/source.form.php', [], ['rbac_read' => 1, 'id' => $this->connectionB]);
        // Analyses importées (#73) : lecture sans formulaire d'import ni suppression.
        $scans = $this->open('front/version.php', ['view' => 'scans']);
        $this->assertStringContainsString('analyse-a-' . $this->suffix, $scans);
        $this->assertStringContainsString('ti-file-search', $scans);
        $this->assertStringNotContainsString('import_scan', $scans);
        $this->assertStringNotContainsString('purge_scan', $scans);
        // Rapports de Trivy Operator (#89) : clusters affichés, sans bouton de lecture.
        $this->assertStringContainsString('dockerinventory-trivy-operator', $scans);
        $this->assertStringNotContainsString('trivy_read', $scans);
        $this->assertRefused('front/source.form.php', [], ['trivy_read' => 1, 'id' => $this->kubernetesB]);
        $this->assertRefused('front/imagescan.form.php', [], ['purge_scan' => 1, 'id' => $this->scans['a']]);
        $this->assertFalse(ImageScan::import('{"matches": []}', 'r.json', 'nginx:1')['ok']);
        $this->assertTrue((new ImageScan())->getFromDB($this->scans['a']));
    }

    /**
     * Analyses importées (#73) : import dans l'entité active avec le droit, nouveau dépôt de la même
     * image qui remplace l'analyse, rattachement au service, suppression avec le droit.
     */
    public function testImageScanIsImportedThenRemovedWithTheRight(): void
    {
        \Session::changeActiveEntities($this->entityA, false);
        $this->setRights(READ, 0, 0, CREATE);
        $service = new Service();
        $this->assertTrue($service->update(['id' => $this->serviceA, 'tag' => '7.4.1', 'image' => 'redis']));
        $this->assertTrue($service->getFromDB($this->serviceA));
        $report = (string) file_get_contents(dirname(__DIR__) . '/fixtures/scans/trivy.json');

        $result = ImageScan::import($report, '../../etc/trivy.json');
        $this->assertTrue($result['ok'], $result['message']);
        $this->scans['import'] = $result['id'];
        $scan = new ImageScan();
        $this->assertTrue($scan->getFromDB($result['id']));
        $this->assertSame($this->entityA, (int) $scan->fields['entities_id']);
        $this->assertSame('trivy.json', $scan->fields['filename']);
        $this->assertSame(6, (int) $scan->fields['total']);
        $this->assertSame($result['id'], ImageScan::import($report, 'trivy.json')['id']);
        $this->assertSame(1, countElementsInTable(ImageScan::getTable(), [
            'image_key'   => 'docker.io/library/redis',
            'entities_id' => $this->entityA,
        ]));
        $this->assertFalse(ImageScan::import('{"a":', 'piege.json')['ok']);

        $card = ImageScan::forService($service);
        $this->assertIsArray($card);
        $this->assertSame($result['id'], $card['id']);
        $this->assertSame('critical', $card['severity_code']);
        $page = $this->open('front/version.php', ['view' => 'scans']);
        $this->assertStringContainsString('import_scan', $page);
        $this->assertStringContainsString('CVE-2099-0001', $page);
        $this->assertStringContainsString('service-a-' . $this->suffix, $page);
        $this->assertStringNotContainsString('analyse-b-' . $this->suffix, $page);
        $this->assertStringNotContainsString('purge_scan', $page);

        // Suppression : refusée sans le droit, et pour une analyse d'une autre entité.
        $this->assertRefused('front/imagescan.form.php', [], ['purge_scan' => 1, 'id' => $result['id']]);
        $this->setRights(READ, 0, 0, CREATE | PURGE);
        $this->assertStringContainsString('purge_scan', $this->open('front/version.php', ['view' => 'scans']));
        $this->assertRefused('front/imagescan.form.php', [], ['purge_scan' => 1, 'id' => $this->scans['b']]);
        $this->assertFalse(ImageScan::remove($this->scans['b']));
        $this->assertTrue((new ImageScan())->getFromDB($this->scans['b']));
        $this->assertSame(
            ImageScan::getPageURL(),
            $this->redirectionOf('front/imagescan.form.php', [], ['purge_scan' => 1, 'id' => $result['id']])
        );
        $this->assertFalse($scan->getFromDB($result['id']));
    }

    /**
     * Exceptions (#71) : enregistrées et supprimées avec le droit du plugin, sur un service visible.
     */
    public function testExceptionIsRecordedThenRemovedWithTheRight(): void
    {
        $this->setRights(READ, 0, CREATE);
        $this->assertSame(Hardening::getPageURL(), $this->redirectionOf('front/hardening.form.php'));
        $this->redirectionOf('front/hardening.form.php', [], self::exceptionPost($this->serviceA));
        $exception = new HardeningException();
        $this->assertTrue($exception->getFromDBByCrit(['plugin_dockerinventory_services_id' => $this->serviceA]));
        $this->assertSame($this->entityA, (int) $exception->fields['entities_id']);
        $service = new Service();
        $this->assertTrue($service->getFromDB($this->serviceA));
        $described = Hardening::describe($service->fields);
        $this->assertSame(1, $described['excepted']);
        $this->assertSame(1, $described['open']);
        $this->assertSame(HardeningMapper::SEVERITY_MEDIUM, $described['worst']);
        $page = $this->open('front/version.php', ['view' => 'hardening']);
        $this->assertStringContainsString('add_exception', $page);
        $this->assertStringNotContainsString('purge_exception', $page);
        // #99 : carte « sans écart critique ni haut » en premier ; l'exception finit aujourd'hui,
        // elle expire bientôt (badge orange, filtre dédié).
        $this->assertLessThan(
            strpos($page, 'data-dockerinventory-card="compliant"'),
            strpos($page, 'data-dockerinventory-card="serious"')
        );
        $this->assertStringContainsString('data-dockerinventory-expiring="1"', $page);
        $this->assertStringContainsString('bg-orange-subtle text-orange-emphasis', $page);
        $this->assertStringContainsString(
            'data-dockerinventory-expiring="1"',
            $this->open('front/version.php', ['view' => 'hardening', 'filter' => Hardening::FILTER_EXPIRING])
        );

        // Justification vide, date hors limites ou écart inconnu : refusés, rien ne change.
        $today = substr((string) $_SESSION['glpi_currenttime'], 0, 10);
        $this->assertNotSame('', HardeningException::record($this->serviceA, HardeningMapper::ROOT_USER, ' ', $today));
        $this->assertNotSame(
            '',
            HardeningException::record($this->serviceA, HardeningMapper::ROOT_USER, 'motif', '2000-01-01')
        );
        $this->assertNotSame('', HardeningException::record($this->serviceA, 'pirate', 'motif', $today));
        $this->assertSame(1, countElementsInTable(HardeningException::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceA,
        ]));

        // Sans le droit de suppression : refus ; avec : supprimée.
        $this->assertRefused('front/hardening.form.php', [], ['purge_exception' => 1, 'id' => $exception->getID()]);
        $this->setRights(READ, 0, CREATE | PURGE);
        $this->assertStringContainsString('purge_exception', $this->open('front/version.php', ['view' => 'hardening']));
        $this->redirectionOf('front/hardening.form.php', [], ['purge_exception' => 1, 'id' => $exception->getID()]);
        $this->assertFalse($exception->getFromDB($exception->getID()));
    }

    /**
     * Charte commune, section 9 (#35) : une seule entrée de menu d'usage, réglages dans la page de
     * configuration du plugin, anciennes adresses redirigées (favoris).
     */
    public function testSingleMenuEntryAndOldAddressesRedirect(): void
    {
        global $PLUGIN_HOOKS;

        $this->assertSame(['assets' => [Menu::class]], $PLUGIN_HOOKS[Hooks::MENU_TOADD]['dockerinventory']);
        $this->assertSame('front/config.php', $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['dockerinventory']);

        $this->setRights(READ, READ | UPDATE);
        $this->assertSame(ConfigPage::url(), $this->redirectionOf('front/connection.php'));
        $this->assertSame(
            ConfigPage::url() . '?is_deleted=0&start=20',
            $this->redirectionOf('front/connection.php', ['is_deleted' => '0', 'start' => '20', 'tab' => 'x'])
        );
        $this->assertSame(LifecycleProduct::getPageURL(), $this->redirectionOf('front/lifecycle.php'));
        $this->assertSame(
            LifecycleProduct::getPageURL(true, ['add' => 'postgres']),
            $this->redirectionOf('front/lifecycle.php', ['add' => 'postgres'])
        );
        $this->assertStringContainsString('tab=lifecycle', LifecycleProduct::getPageURL());
        $this->assertSame(ConfigPage::url(), Connection::getSearchURL());

        // Encadré « Version du plugin » (#121) : premier onglet seulement, avec son réglage.
        $values = \Config::getConfigurationValues(Settings::CONTEXT, [ConfigPage::VERSION_CHECK]);
        try {
            ConfigPage::saveVersionCheck(false);
            // Assistant de configuration déjà ouvert dans la session : la page ne redirige pas (#180).
            $_SESSION[SetupWizard::SESSION_OPENED] = true;
            $html = $this->open('front/config.php');
            $this->assertStringContainsString('dockerinventory-plugin-version', $html);
            $this->assertStringContainsString('name="save_version_check"', $html);
            $this->assertStringContainsString('v' . PLUGIN_DOCKERINVENTORY_VERSION, $html);
            $this->assertStringNotContainsString(
                'dockerinventory-plugin-version',
                $this->open('front/config.php', ['tab' => ConfigPage::TAB_REGISTRIES])
            );
            $this->assertSame(
                ConfigPage::url(),
                $this->redirectionOf('front/config.php', [], ['save_version_check' => 1, 'version_check' => 1])
            );
            $this->assertTrue(ConfigPage::versionCheck());
        } finally {
            \Config::setConfigurationValues(Settings::CONTEXT, $values + [ConfigPage::VERSION_CHECK => '1']);
        }

        // Page de configuration : chaque onglet s'ouvre, avec la barre d'onglets.
        foreach (ConfigPage::TABS as $tab) {
            $html = $this->open('front/config.php', ['tab' => $tab]);
            $this->assertStringContainsString('aria-current="page"', $html, $tab);
            foreach (ConfigPage::TABS as $other) {
                $this->assertStringContainsString(htmlescape(ConfigPage::url($other)), $html, $tab);
            }
        }

        // Sous-pages de l'entrée Parc > Inventaire Docker : la même barre d'onglets partout.
        $pages = [
            ['front/service.php', []],
            ['front/version.php', []],
            ['front/version.php', ['view' => 'harbor']],
            ['front/version.php', ['view' => 'eol']],
            ['front/version.php', ['view' => 'exposure']],
            ['front/version.php', ['view' => 'scans']],
            ['front/version.php', ['view' => 'access']],
            ['front/version.php', ['view' => 'access_portainer']],
        ];
        foreach ($pages as [$page, $get]) {
            $html = $this->open($page, $get);
            foreach (Menu::tabs('') as $tab) {
                $this->assertStringContainsString(htmlescape($tab['url']), $html, $page . json_encode($get));
            }
        }
        // Charte commune : 7 onglets au plus (#90) ; Fin de support est rangée sous Versions, atteinte
        // par la sous-navigation des deux écrans.
        $this->assertLessThanOrEqual(7, count(Menu::tabs('')));
        $this->assertNotContains(ImageVersion::getEolURL(), array_column(Menu::tabs(''), 'url'));
        $this->assertSame([], Menu::subtabs(Menu::TAB_HARBOR));
        // Utilisateurs Portainer (#81) : écran rangé sous Accès et activité, pas un onglet de plus.
        $this->assertNotContains(PortainerAccess::getPageURL(), array_column(Menu::tabs(''), 'url'));
        foreach ([Menu::TAB_ACCESS, Menu::TAB_ACCESS_PORTAINER] as $view) {
            $subtabs = Menu::subtabs($view);
            $this->assertSame(
                [AccessReview::getPageURL(), PortainerAccess::getPageURL()],
                array_column($subtabs, 'url')
            );
            $this->assertSame(
                [$view === Menu::TAB_ACCESS, $view === Menu::TAB_ACCESS_PORTAINER],
                array_column($subtabs, 'active')
            );
            $active = array_values(array_filter(Menu::tabs($view), static fn (array $t): bool => $t['active']));
            $this->assertSame([AccessReview::getPageURL()], array_column($active, 'url'));
        }
        $this->assertStringContainsString(
            htmlescape(PortainerAccess::getPageURL()),
            $this->open('front/version.php', ['view' => 'access'])
        );
        foreach ([Menu::TAB_VERSIONS, Menu::TAB_EOL] as $view) {
            $subtabs = Menu::subtabs($view);
            $this->assertCount(2, $subtabs);
            $expected = [$view === Menu::TAB_VERSIONS, $view === Menu::TAB_EOL];
            $this->assertSame($expected, array_column($subtabs, 'active'));
            $active = array_values(array_filter(Menu::tabs($view), static fn (array $t): bool => $t['active']));
            $this->assertCount(1, $active);
            $this->assertSame(ImageVersion::getOverviewURL(), $active[0]['url']);
        }
        $this->assertStringContainsString(htmlescape(ImageVersion::getEolURL()), $this->open('front/version.php', []));
        $this->assertStringContainsString(
            htmlescape(ImageVersion::getOverviewURL()),
            $this->open('front/version.php', ['view' => 'eol'])
        );

        // Administrateur sans droit sur l'inventaire : pas d'entrée Parc, mais la configuration.
        $this->setRights(0, READ | UPDATE);
        $this->assertFalse(Menu::getMenuContent());
        $this->assertSame(LifecycleProduct::getPageURL(), $this->redirectionOf('front/lifecycle.php'));
    }

    /**
     * Navigation (#118) : les lectures « … maintenant » sont dans les écrans d'usage de Parc >
     * Inventaire Docker, la configuration ne garde que les réglages et « Tester la connexion », et
     * les anciens boutons de la configuration redirigent vers le nouvel écran.
     */
    public function testManualReadsAreInUsageScreensOnly(): void
    {
        \Session::changeActiveEntities($this->entityA, false);
        $this->setRights(READ, READ | UPDATE);

        $services = $this->open('front/service.php');
        $this->assertStringContainsString('dockerinventory-sources', $services);
        $this->assertStringContainsString('harbor-a-' . $this->suffix, $services);
        // Entités actives seulement (la page peut citer les requêtes SQL en mode débogage).
        $names = array_column(Connection::sourceRows(), 'name');
        $this->assertContains('harbor-a-' . $this->suffix, $names);
        $this->assertNotContains('harbor-b-' . $this->suffix, $names);
        $this->assertStringContainsString('name="read"', $services);
        $this->assertStringContainsString('source.form.php', $services);
        $this->assertStringContainsString('name="harbor_read"', $this->open('front/version.php', ['view' => 'harbor']));
        $scans = $this->open('front/version.php', ['view' => 'scans']);
        $this->assertStringContainsString('download_exploits', $scans);
        $this->assertStringContainsString('import_exploits', $scans);
        $this->assertStringContainsString('name="registry_check"', $this->open('front/version.php'));

        // Configuration : réglages seulement, ni lecture ni lien vers un écran d'usage.
        $forbidden = [
            // Le menu de GLPI, dans l'en-tête, mène aux écrans d'usage : seuls les liens du contenu comptent.
            'name="import"', 'harbor_import', 'name="refresh"', 'download_exploits', 'import_exploits',
            'source.form.php', 'front/service.form.php', 'filter=kev', 'rbac_read',
        ];
        $pages = [];
        foreach ([...ConfigPage::TABS, ConfigPage::TAB_SCORE, ConfigPage::TAB_ENVIRONMENTS] as $tab) {
            $pages['onglet ' . $tab] = $this->open('front/config.php', ['tab' => $tab]);
        }
        // Fiche d'une connexion : son contenu est chargé par l'onglet principal, rendu ici directement.
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->harbors['a']));
        ob_start();
        $connection->showForm($this->harbors['a']);
        $pages['fiche Harbor'] = (string) ob_get_clean();
        $this->assertStringContainsString('name="test"', $pages['fiche Harbor']);
        foreach ($pages as $where => $html) {
            foreach ($forbidden as $needle) {
                $this->assertStringNotContainsString($needle, $html, $where);
            }
        }

        // Anciens boutons : encore acceptés, puis l'écran d'usage (fin de support désactivée : aucun appel).
        $settings = \Config::getConfigurationValues(Settings::CONTEXT);
        Settings::save(false, Settings::DEFAULT_WARNING_DAYS);
        try {
            $this->assertSame(
                ImageVersion::getEolURL(),
                $this->redirectionOf('front/config.php', [], ['refresh' => 1])
            );
        } finally {
            \Config::setConfigurationValues(Settings::CONTEXT, $settings);
        }
        $this->assertSame(Service::getSearchURL(), $this->redirectionOf('front/source.form.php'));

        // Revue des droits (#90) : le bouton n'apparaît qu'avec un cluster visible.
        $this->assertStringNotContainsString(
            'name="rbac_read"',
            $this->open('front/version.php', ['view' => 'access'])
        );
        \Session::changeActiveEntities(0, true);
        $this->assertStringContainsString('name="rbac_read"', $this->open('front/version.php', ['view' => 'access']));
        \Session::changeActiveEntities($this->entityA, false);

        // Connexion d'une autre entité : lecture refusée, rien n'est lu.
        $this->assertRefused('front/source.form.php', [], ['read' => 1, 'id' => $this->harbors['b']]);
        $this->assertRefused('front/source.form.php', [], ['harbor_read' => 1, 'id' => $this->harbors['b']]);
        $this->assertRefused('front/source.form.php', [], ['rbac_read' => 1, 'id' => $this->kubernetesB]);
        $kubernetes = new Connection();
        $this->assertTrue($kubernetes->getFromDB($this->kubernetesB));
        $this->assertNull($kubernetes->fields['last_rbac_date']);
        // Revue des accès Portainer (#81) : serveur d'une autre entité, rien n'est lu.
        $this->assertRefused('front/source.form.php', [], ['rbac_read' => 1, 'id' => $this->connectionB]);
        $portainer = new Connection();
        $this->assertTrue($portainer->getFromDB($this->connectionB));
        $this->assertNull($portainer->fields['last_rbac_date']);
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->harbors['b']));
        $this->assertNull($connection->fields['last_scan_date']);
    }

    public function testObjectOfAnotherEntityIsRefused(): void
    {
        \Session::changeActiveEntities($this->entityA, false);
        // Profil administrateur : seule l'entité arrête l'accès.
        $this->setRights(READ, READ | UPDATE);

        $this->assertTrue((new Service())->can($this->serviceA, READ));
        $this->assertFalse((new Service())->can($this->serviceB, READ));
        $this->assertFalse((new Connection())->can($this->connectionB, READ));

        $this->assertRefused('front/service.form.php', ['id' => $this->serviceB]);
        $this->assertRefused('front/connection.form.php', ['id' => $this->connectionB]);
        $renamed = 'renomme-' . $this->suffix;
        foreach (['update', 'test', 'import', 'harbor_import', 'purge'] as $action) {
            $this->assertRefused(
                'front/connection.form.php',
                [],
                [$action => 1, 'id' => $this->connectionB, 'name' => $renamed]
            );
        }
        $connection = new Connection();
        $this->assertTrue($connection->getFromDB($this->connectionB));
        $this->assertSame('portainer-b-' . $this->suffix, $connection->fields['name']);

        // Connexion Kubernetes d'une autre entité : ni fiche, ni test, ni import (#31).
        $this->assertFalse((new Connection())->can($this->kubernetesB, READ));
        $this->assertRefused('front/connection.form.php', ['id' => $this->kubernetesB]);
        foreach (['update', 'test', 'import', 'purge'] as $action) {
            $this->assertRefused(
                'front/connection.form.php',
                [],
                [$action => 1, 'id' => $this->kubernetesB, 'name' => $renamed]
            );
        }
        $this->assertTrue($connection->getFromDB($this->kubernetesB));
        $this->assertSame('kubernetes-b-' . $this->suffix, $connection->fields['name']);
        $this->assertNull($connection->fields['last_import_date']);

        // Listes et onglets : rien de l'entité B.
        $versions = $this->open('front/version.php');
        $this->assertStringContainsString('service-a-' . $this->suffix, $versions);
        $this->assertStringNotContainsString('service-b-' . $this->suffix, $versions);
        $this->assertStringNotContainsString('image-b-' . $this->suffix, $versions);
        $exposure = $this->open('front/version.php', ['view' => 'exposure']);
        $this->assertStringContainsString('service-a-' . $this->suffix, $exposure);
        $this->assertStringNotContainsString('service-b-' . $this->suffix, $exposure);
        $this->assertSame([$this->serviceA], array_column(Exposure::overview()['services'], 'id'));
        $serviceB = new Service();
        $this->assertTrue($serviceB->getFromDB($this->serviceB));
        $this->assertFalse(Exposure::displayTabContentForItem($serviceB));
        // Configuration à risque (#71) : ni écarts ni exception sur un service de l'entité B.
        $this->setRights(READ, READ | UPDATE, CREATE | PURGE);
        $hardening = $this->open('front/version.php', ['view' => 'hardening']);
        $this->assertStringContainsString('service-a-' . $this->suffix, $hardening);
        $this->assertStringNotContainsString('service-b-' . $this->suffix, $hardening);
        $this->assertSame([$this->serviceA], array_column(Hardening::overview()['services'], 'id'));
        $this->assertFalse(Hardening::displayTabContentForItem($serviceB));
        $this->assertRefused('front/hardening.form.php', [], self::exceptionPost($this->serviceB));
        $this->assertNotSame('', HardeningException::record(
            $this->serviceB,
            HardeningMapper::ROOT_USER,
            'motif',
            substr((string) $_SESSION['glpi_currenttime'], 0, 10)
        ));
        $this->assertSame(0, countElementsInTable(HardeningException::getTable(), [
            'plugin_dockerinventory_services_id' => $this->serviceB,
        ]));
        $harbor = $this->open('front/version.php', ['view' => 'harbor', 'artifacts' => 'all']);
        $this->assertStringContainsString('projet-a-' . $this->suffix, $harbor);
        $this->assertStringNotContainsString('projet-b-' . $this->suffix, $harbor);
        // Registres maîtrisés (#48) : seuls les hôtes des connexions Harbor de l'entité A sont
        // affichés ; la provenance des images reste évaluée avec tous les hôtes.
        $this->assertStringNotContainsString($this->harborHost('b'), $harbor);
        $this->assertStringNotContainsString(
            $this->harborHost('b'),
            $this->open('front/config.php', ['tab' => ConfigPage::TAB_REGISTRIES])
        );
        $this->assertContains($this->harborHost('a'), HarborArtifact::visibleHarborHosts());
        $this->assertNotContains($this->harborHost('b'), HarborArtifact::visibleHarborHosts());
        $this->assertNotContains($this->harborHost('b'), HarborArtifact::visibleManagedHosts());
        $overview = HarborArtifact::overview('', '', '', false);
        $this->assertNotContains($this->harborHost('b'), $overview['managed_hosts']);
        if (HarborSettings::configuredHosts() === []) {
            $this->assertContains($this->harborHost('b'), HarborArtifact::managedHosts());
            $this->assertStringContainsString($this->harborHost('a'), $harbor);
        }
        $images = array_column(ImageVersion::fetch([]), 'image');
        $this->assertContains('image-a-' . $this->suffix, $images);
        $this->assertNotContains('image-b-' . $this->suffix, $images);

        $appliance = new Appliance();
        $this->assertTrue($appliance->getFromDB($this->applianceB));
        $serviceB = new Service();
        $this->assertTrue($serviceB->getFromDB($this->serviceB));
        ob_start();
        try {
            $this->assertFalse(Service::displayTabContentForItem($appliance));
            $this->assertFalse(ImageVersion::displayTabContentForItem($appliance));
            $this->assertFalse(ImageVersion::displayTabContentForItem($serviceB));
        } finally {
            $this->assertSame('', ob_get_clean());
        }
    }
}

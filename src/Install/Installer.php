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

namespace GlpiPlugin\Dockerinventory\Install;

use Config;
use CronTask;
use DBConnection;
use DisplayPreference;
use GlpiPlugin\Dockerinventory\Certificate;
use GlpiPlugin\Dockerinventory\ConfigPage;
use GlpiPlugin\Dockerinventory\Connection;
use GlpiPlugin\Dockerinventory\Digest;
use GlpiPlugin\Dockerinventory\Digest\DigestSettings;
use GlpiPlugin\Dockerinventory\ExploitSignal;
use GlpiPlugin\Dockerinventory\Harbor\HarborSettings;
use GlpiPlugin\Dockerinventory\HarborArtifact;
use GlpiPlugin\Dockerinventory\Hardening;
use GlpiPlugin\Dockerinventory\HardeningException;
use GlpiPlugin\Dockerinventory\ImageScan;
use GlpiPlugin\Dockerinventory\ImageVersion;
use GlpiPlugin\Dockerinventory\InventoryStore;
use GlpiPlugin\Dockerinventory\License\LicenseSettings;
use GlpiPlugin\Dockerinventory\Lifecycle\Settings;
use GlpiPlugin\Dockerinventory\LifecycleProduct;
use GlpiPlugin\Dockerinventory\Portainer\ServerAddress;
use GlpiPlugin\Dockerinventory\RiskCombination;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use GlpiPlugin\Dockerinventory\Service;
use GlpiPlugin\Dockerinventory\ServiceDrift;
use GlpiPlugin\Dockerinventory\ServiceScore;
use GlpiPlugin\Dockerinventory\SetupWizard;
use GlpiPlugin\Dockerinventory\Sizing\SizingSettings;
use GlpiPlugin\Dockerinventory\VolumeBackup;
use Migration;
use ProfileRight;

/**
 * Installation, mise à jour et désinstallation. Tables créées une fois (CREATE TABLE seulement
 * ici), évolutions futures par Migration. La désinstallation retire les données du plugin et tout
 * ce qu'il a écrit dans les tables du cœur (droit, tâche automatique, préférences d'affichage),
 * mais jamais les applications (Appliance) créées pour les stacks ni les tickets de mise à jour :
 * ce sont des objets GLPI que les utilisateurs ont pu compléter et lier.
 */
final class Installer
{
    public const TABLES = [
        'glpi_plugin_dockerinventory_connections',
        'glpi_plugin_dockerinventory_stacks',
        'glpi_plugin_dockerinventory_services',
        'glpi_plugin_dockerinventory_nodes',
        'glpi_plugin_dockerinventory_services_nodes',
        'glpi_plugin_dockerinventory_serviceusages',
        'glpi_plugin_dockerinventory_imageversions',
        'glpi_plugin_dockerinventory_registrytags',
        'glpi_plugin_dockerinventory_tickets',
        'glpi_plugin_dockerinventory_lifecycleproducts',
        'glpi_plugin_dockerinventory_lifecycles',
        'glpi_plugin_dockerinventory_eoltickets',
        'glpi_plugin_dockerinventory_apimigrations',
        'glpi_plugin_dockerinventory_k8snamespaces',
        'glpi_plugin_dockerinventory_helmreleases',
        'glpi_plugin_dockerinventory_platformtickets',
        'glpi_plugin_dockerinventory_harborprojects',
        'glpi_plugin_dockerinventory_harborartifacts',
        'glpi_plugin_dockerinventory_harborfindings',
        'glpi_plugin_dockerinventory_vulntickets',
        'glpi_plugin_dockerinventory_envtickets',
        'glpi_plugin_dockerinventory_versionchanges',
        'glpi_plugin_dockerinventory_hardeningexceptions',
        'glpi_plugin_dockerinventory_imagescans',
        'glpi_plugin_dockerinventory_exploitsignals',
        'glpi_plugin_dockerinventory_volumebackups',
        'glpi_plugin_dockerinventory_certificates',
        'glpi_plugin_dockerinventory_rbacbindings',
        'glpi_plugin_dockerinventory_rbacaccounts',
        'glpi_plugin_dockerinventory_portainerusers',
        'glpi_plugin_dockerinventory_benchmarks',
        'glpi_plugin_dockerinventory_nucleiscans',
        'glpi_plugin_dockerinventory_nucleifindings',
        'glpi_plugin_dockerinventory_digests',
        'glpi_plugin_dockerinventory_imagesboms',
        'glpi_plugin_dockerinventory_runtimealerts',
    ];

    public const CRON_NAME = 'portainerimport';
    public const CRON_WUD = 'wudimport';
    public const CRON_REGISTRY = 'registrycheck';
    public const CRON_HARBOR = 'harborimport';
    public const CRON_KUBERNETES = 'kubernetesimport';
    public const CRON_AGENT = 'agentimport';
    public const CRON_PROXMOX = 'proxmoximport';
    public const CRON_FALCO = 'falcoimport';
    public const CRON_DOCKER = 'dockerimport';

    /** Colonnes affichées par défaut dans la liste des services (options de recherche de Service). */
    private const DEFAULT_COLUMNS = [8, ServiceScore::SEARCH_OPTION, ServiceDrift::SEARCH_OPTION, 3, 4, 6, 7, 10, 11];

    /** Colonnes affichées par défaut dans la recherche des versions (options de ImageVersion). */
    private const VERSION_COLUMNS = [1, 3, 4, 5, 6, 7, 8, 9, 10];

    /** Colonnes affichées par défaut dans la liste des connexions : type, adresse, active, dernier import. */
    private const CONNECTION_COLUMNS = [7, 3, 4, 5];

    public function install(Migration $migration): bool
    {
        $created = $this->createTables();
        $this->migrate($migration);
        if (in_array(LifecycleProduct::getTable(), $created, true)) {
            // Correspondances image => produit fournies, une seule fois (modifiables ensuite).
            LifecycleProduct::installDefaults();
        }

        $firstInstall = countElementsInTable('glpi_profilerights', ['name' => Service::RIGHTNAME]) === 0;
        if ($firstInstall) {
            // Une seule fois : addProfileRights() insère sans vérifier, et la mise à jour d'une
            // version à l'autre repasse par install() (doublon refusé par la clé unique).
            ProfileRight::addProfileRights([Service::RIGHTNAME]);
            $this->grantReadToAdministrators();
            $this->installDisplayPreferences(Service::class, self::DEFAULT_COLUMNS);
        }
        // 0.12.0 => exceptions aux écarts de configuration (#71) : droit ajouté une seule fois,
        // accordé aux administrateurs de la configuration de GLPI.
        if (countElementsInTable('glpi_profilerights', ['name' => HardeningException::RIGHTNAME]) === 0) {
            ProfileRight::addProfileRights([HardeningException::RIGHTNAME]);
            $this->grantToAdministrators([HardeningException::RIGHTNAME => CREATE | PURGE]);
        }
        // 0.14.0 => analyses d'images importées (#73) : même règle.
        if (countElementsInTable('glpi_profilerights', ['name' => ImageScan::RIGHTNAME]) === 0) {
            ProfileRight::addProfileRights([ImageScan::RIGHTNAME]);
            $this->grantToAdministrators([ImageScan::RIGHTNAME => CREATE | PURGE]);
        }
        // 0.17.0 => sauvegardes déclarées des volumes (#78) : même règle.
        if (countElementsInTable('glpi_profilerights', ['name' => VolumeBackup::RIGHTNAME]) === 0) {
            ProfileRight::addProfileRights([VolumeBackup::RIGHTNAME]);
            $this->grantToAdministrators([VolumeBackup::RIGHTNAME => CREATE | PURGE]);
        }
        $this->addServiceColumn(ScoreSettings::COLUMN_ADDED, ServiceScore::SEARCH_OPTION);
        $this->addServiceColumn(ServiceDrift::COLUMN_ADDED, ServiceDrift::SEARCH_OPTION);
        $defaults = [ImageVersion::class => self::VERSION_COLUMNS, Connection::class => self::CONNECTION_COLUMNS];
        foreach ($defaults as $itemtype => $columns) {
            if (countElementsInTable(DisplayPreference::getTable(), ['itemtype' => $itemtype]) === 0) {
                $this->installDisplayPreferences($itemtype, $columns);
            }
        }

        self::registerCronTasks();
        // Rappels avant expiration (#99, #78) : modèle et notification créés une seule fois.
        ExpiryNotification::install();
        CertificateNotification::install();
        // Premier échec de lecture d'une connexion : même règle.
        ConnectionNotification::install();
        // Récapitulatif périodique (#86) : même règle ; rien ne part tant qu'il n'est pas activé.
        DigestNotification::install();

        $migration->executeMigration();

        return true;
    }

    /**
     * Tâches automatiques du plugin, enregistrées si absentes (une tâche existante garde ses
     * réglages). Appelée aussi quand la désinstallation est refusée faute de sauvegarde : le cœur
     * les a retirées avant d'appeler la désinstallation du plugin.
     */
    public static function registerCronTasks(): void
    {
        $crons = [
            self::CRON_NAME, self::CRON_WUD, self::CRON_REGISTRY, self::CRON_HARBOR, self::CRON_KUBERNETES,
            self::CRON_AGENT, self::CRON_PROXMOX, self::CRON_FALCO, self::CRON_DOCKER,
        ];
        foreach ($crons as $cron) {
            CronTask::register(Connection::class, $cron, HOUR_TIMESTAMP, [
                'state'         => CronTask::STATE_WAITING,
                'logs_lifetime' => 30,
            ]);
        }
        // Fin de support : une fois par jour, sans effet tant que la source est désactivée.
        CronTask::register(LifecycleProduct::class, LifecycleProduct::CRON_NAME, DAY_TIMESTAMP, [
            'state'         => CronTask::STATE_WAITING,
            'logs_lifetime' => 30,
        ]);
        // Exploitation connue (#84) : téléchargement quotidien désactivé tant que l'administrateur
        // ne l'active pas (état gardé si la tâche existe déjà).
        CronTask::register(ExploitSignal::class, ExploitSignal::CRON_NAME, DAY_TIMESTAMP, [
            'state'         => CronTask::STATE_DISABLE,
            'logs_lifetime' => 30,
        ]);

        // Rappel avant l'expiration d'une exception (#99) : une fois par jour, notification à
        // l'auteur de l'exception.
        CronTask::register(HardeningException::class, HardeningException::CRON_NAME, DAY_TIMESTAMP, [
            'state'         => CronTask::STATE_WAITING,
            'logs_lifetime' => 30,
        ]);
        // Certificats TLS des routes d'entrée (#78) : lecture quotidienne désactivée tant que
        // l'administrateur ne l'active pas (elle se connecte aux hôtes des routes) ; rappel envoyé
        // par la même tâche.
        CronTask::register(Certificate::class, Certificate::CRON_NAME, DAY_TIMESTAMP, [
            'state'         => CronTask::STATE_DISABLE,
            'logs_lifetime' => 30,
        ]);
        // Récapitulatif périodique (#86) : passage quotidien, sans effet tant que le récapitulatif
        // n'est pas activé dans la configuration du plugin et que la période n'est pas écoulée.
        CronTask::register(Digest::class, Digest::CRON_NAME, DAY_TIMESTAMP, [
            'state'         => CronTask::STATE_WAITING,
            'logs_lifetime' => 30,
        ]);
    }

    public function uninstall(): bool
    {
        global $DB;

        CronTask::unregister('dockerinventory');
        ProfileRight::deleteProfileRights([
            Service::RIGHTNAME,
            HardeningException::RIGHTNAME,
            ImageScan::RIGHTNAME,
            VolumeBackup::RIGHTNAME,
        ]);
        // Avant le nettoyage général : cibles, traductions et liens des notifications avec elles.
        ExpiryNotification::uninstall();
        CertificateNotification::uninstall();
        ConnectionNotification::uninstall();
        DigestNotification::uninstall();
        DigestSettings::uninstall();
        Certificate::uninstallSettings();
        $this->deleteCoreRowsOfPluginItemtypes();
        Settings::delete();
        HarborSettings::delete();
        ExploitSignal::uninstall();
        // Composant « Version du plugin » (#121) : réglage et état mis en cache.
        ConfigPage::uninstallVersionCheck();
        // Combinaisons à risque (#85) : exposition prise en compte.
        RiskCombination::uninstallSettings();
        // Score de santé (#83) : poids et seuils.
        ScoreSettings::uninstall();
        // Dérive (#87) : correspondance des environnements, colonne ajoutée.
        ServiceDrift::uninstallSettings();
        // Dimensionnement (#93) : seuils.
        SizingSettings::uninstall();
        // Licences à surveiller (#77).
        LicenseSettings::uninstall();
        // Protections des namespaces (#199) : gravités choisies.
        Hardening::uninstallSettings();
        // Assistant de première configuration (#180) : étapes passées, assistant terminé.
        SetupWizard::uninstall();

        foreach (self::TABLES as $table) {
            $DB->dropTable($table, true);
        }

        return true;
    }

    /**
     * @return list<string> Tables créées par cet appel.
     */
    private function createTables(): array
    {
        global $DB;

        $charset = DBConnection::getDefaultCharset();
        $collation = DBConnection::getDefaultCollation();
        $sign = DBConnection::getDefaultPrimaryKeySignOption();
        $options = "ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC";

        $definitions = [
            'glpi_plugin_dockerinventory_connections' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `is_active` tinyint NOT NULL DEFAULT '1',
                `type` varchar(32) NOT NULL DEFAULT 'portainer',
                `url` varchar(255) NOT NULL DEFAULT '',
                `host` varchar(255) NOT NULL DEFAULT '',
                `port` int NOT NULL DEFAULT '0',
                `base_path` varchar(255) NOT NULL DEFAULT '',
                `username` varchar(255) NOT NULL DEFAULT '',
                `api_key` text,
                `registry_host` varchar(255) NOT NULL DEFAULT '',
                `harbor_details` tinyint NOT NULL DEFAULT '0',
                `harbor_sbom` tinyint NOT NULL DEFAULT '0',
                `ca_certificate` text,
                `client_certificate` text,
                `k8s_excluded_namespaces` text,
                `allow_http` tinyint NOT NULL DEFAULT '0',
                `applianceenvironments_id` int {$sign} NOT NULL DEFAULT '0',
                `ticket_enabled` tinyint NOT NULL DEFAULT '0',
                `ticket_threshold` varchar(16) NOT NULL DEFAULT 'major',
                `ticket_itilcategories_id` int {$sign} NOT NULL DEFAULT '0',
                `ticket_groups_id` int {$sign} NOT NULL DEFAULT '0',
                `ticket_tickettemplates_id` int {$sign} NOT NULL DEFAULT '0',
                `ticket_eol_enabled` tinyint NOT NULL DEFAULT '0',
                `ticket_eol_days` int NOT NULL DEFAULT '90',
                `ticket_vuln_enabled` tinyint NOT NULL DEFAULT '0',
                `ticket_vuln_severity` varchar(16) NOT NULL DEFAULT 'critical',
                `last_import_date` timestamp NULL DEFAULT NULL,
                `last_import_status` tinyint NOT NULL DEFAULT '0',
                `last_import_report` text,
                `last_success_date` timestamp NULL DEFAULT NULL,
                `last_scan_date` timestamp NULL DEFAULT NULL,
                `last_scan_status` tinyint NOT NULL DEFAULT '0',
                `last_scan_report` text,
                `comment` text,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `name` (`name`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `is_active` (`is_active`),
                KEY `type` (`type`),
                KEY `applianceenvironments_id` (`applianceenvironments_id`)",
            'glpi_plugin_dockerinventory_stacks' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `endpoint_uid` int NOT NULL DEFAULT '0',
                `stack_uid` int NOT NULL DEFAULT '0',
                `kind` varchar(16) NOT NULL DEFAULT 'swarm',
                `compose_project` varchar(255) NOT NULL DEFAULT '',
                `name` varchar(255) NOT NULL DEFAULT '',
                `appliances_id` int {$sign} NOT NULL DEFAULT '0',
                `missing_services` text,
                `is_retired` tinyint NOT NULL DEFAULT '0',
                `last_seen` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `stack_uid`, `endpoint_uid`,
                    `compose_project`),
                KEY `appliances_id` (`appliances_id`)",
            'glpi_plugin_dockerinventory_services' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `endpoint_uid` int NOT NULL DEFAULT '0',
                `endpoint_name` varchar(255) NOT NULL DEFAULT '',
                `service_uid` varchar(255) NOT NULL DEFAULT '',
                `kind` varchar(16) NOT NULL DEFAULT 'swarm',
                `stack_name` varchar(255) NOT NULL DEFAULT '',
                `plugin_dockerinventory_stacks_id` int {$sign} NOT NULL DEFAULT '0',
                `appliances_id` int {$sign} NOT NULL DEFAULT '0',
                `image` varchar(255) NOT NULL DEFAULT '',
                `tag` varchar(255) NOT NULL DEFAULT '',
                `digest` varchar(255) NOT NULL DEFAULT '',
                `image_created` timestamp NULL DEFAULT NULL,
                `mode` varchar(32) NOT NULL DEFAULT '',
                `replicas` int DEFAULT NULL,
                `running_replicas` int NOT NULL DEFAULT '0',
                `ports` text,
                `networks` text,
                `secrets` text,
                `volumes` text,
                `state` varchar(64) NOT NULL DEFAULT '',
                `restart_policy` varchar(64) NOT NULL DEFAULT '',
                `container_uids` text,
                `container_names` text,
                `routes` text,
                `hardening` text,
                `volumes_unbacked` int NOT NULL DEFAULT '0',
                `drift_status` varchar(16) NOT NULL DEFAULT 'unverified',
                `drift` text,
                `environment_label` varchar(64) NOT NULL DEFAULT '',
                `resources` text,
                `sizing_status` varchar(16) NOT NULL DEFAULT '',
                `limits_status` varchar(16) NOT NULL DEFAULT '',
                `os_name` varchar(64) NOT NULL DEFAULT '',
                `os_version` varchar(32) NOT NULL DEFAULT '',
                `os_product` varchar(64) NOT NULL DEFAULT '',
                `computers_id` int {$sign} NOT NULL DEFAULT '0',
                `lxc` text,
                `is_retired` tinyint NOT NULL DEFAULT '0',
                `date_retired` timestamp NULL DEFAULT NULL,
                `last_seen` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `service_uid`),
                KEY `name` (`name`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `plugin_dockerinventory_stacks_id` (`plugin_dockerinventory_stacks_id`),
                KEY `appliances_id` (`appliances_id`),
                KEY `kind` (`kind`),
                KEY `is_retired` (`is_retired`)",
            'glpi_plugin_dockerinventory_nodes' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `endpoint_uid` int NOT NULL DEFAULT '0',
                `node_uid` varchar(64) NOT NULL DEFAULT '',
                `hostname` varchar(255) NOT NULL DEFAULT '',
                `role` varchar(32) NOT NULL DEFAULT '',
                `availability` varchar(32) NOT NULL DEFAULT '',
                `state` varchar(32) NOT NULL DEFAULT '',
                `engine_version` varchar(64) NOT NULL DEFAULT '',
                `address` varchar(255) NOT NULL DEFAULT '',
                `computers_id` int {$sign} NOT NULL DEFAULT '0',
                `is_retired` tinyint NOT NULL DEFAULT '0',
                `last_seen` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `node_uid`),
                KEY `computers_id` (`computers_id`)",
            'glpi_plugin_dockerinventory_services_nodes' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_nodes_id` int {$sign} NOT NULL DEFAULT '0',
                `running_tasks` int NOT NULL DEFAULT '0',
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`, `plugin_dockerinventory_nodes_id`),
                KEY `plugin_dockerinventory_nodes_id` (`plugin_dockerinventory_nodes_id`)",
            // Consommation mesurée (#93) : une ligne par service et par jour, quatorze jours au plus.
            // Processeur en microcœurs, mémoire en octets ; counters : derniers compteurs de Docker.
            'glpi_plugin_dockerinventory_serviceusages' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `day` date DEFAULT NULL,
                `samples` int NOT NULL DEFAULT '0',
                `cpu_samples` int NOT NULL DEFAULT '0',
                `cpu_sum` bigint NOT NULL DEFAULT '0',
                `cpu_max` bigint NOT NULL DEFAULT '0',
                `mem_sum` bigint NOT NULL DEFAULT '0',
                `mem_max` bigint NOT NULL DEFAULT '0',
                `first_at` timestamp NULL DEFAULT NULL,
                `last_at` timestamp NULL DEFAULT NULL,
                `counters` text,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`, `day`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`)",
            // Une ligne par service suivi (container_uid vide) ou par conteneur sans service
            // (plugin_dockerinventory_services_id = 0), pour chaque connexion WUD ; repli sans WUD
            // (source « registry ») : une ligne par service, connexion Harbor ou 0 (Docker Hub,
            // registre inconnu).
            'glpi_plugin_dockerinventory_imageversions' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `container_uid` varchar(128) NOT NULL DEFAULT '',
                `containers` text,
                `container_count` int NOT NULL DEFAULT '0',
                `image` varchar(255) NOT NULL DEFAULT '',
                `registry_name` varchar(255) NOT NULL DEFAULT '',
                `registry_url` varchar(255) NOT NULL DEFAULT '',
                `deployed_tag` varchar(255) NOT NULL DEFAULT '',
                `deployed_digest` varchar(255) NOT NULL DEFAULT '',
                `image_created` timestamp NULL DEFAULT NULL,
                `latest_tag` varchar(255) NOT NULL DEFAULT '',
                `latest_digest` varchar(255) NOT NULL DEFAULT '',
                `gap` varchar(16) NOT NULL DEFAULT '',
                `update_available` tinyint NOT NULL DEFAULT '0',
                `is_out_of_sync` tinyint NOT NULL DEFAULT '0',
                `deployed_versions` text,
                `match_method` varchar(32) NOT NULL DEFAULT '',
                `source` varchar(16) NOT NULL DEFAULT 'wud',
                `error` varchar(255) NOT NULL DEFAULT '',
                `date_checked` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `plugin_dockerinventory_services_id`,
                    `container_uid`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `plugin_dockerinventory_services_id` (`plugin_dockerinventory_services_id`),
                KEY `gap` (`gap`)",
            // Cache des tags de Docker Hub (une lecture par image et par jour au plus).
            'glpi_plugin_dockerinventory_registrytags' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `registry` varchar(16) NOT NULL DEFAULT '',
                `repository` varchar(255) NOT NULL DEFAULT '',
                `tags` mediumtext,
                `error` varchar(64) NOT NULL DEFAULT '',
                `date_checked` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`registry`, `repository`),
                KEY `date_checked` (`date_checked`)",
            // Ticket de mise à jour suivi pour chaque service, et la situation qu'il décrit
            // (dernier ticket ou suivi) : un seul ticket par service, suivi quand elle change.
            'glpi_plugin_dockerinventory_tickets' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `gap` varchar(16) NOT NULL DEFAULT '',
                `deployed_tag` varchar(255) NOT NULL DEFAULT '',
                `latest_tag` varchar(255) NOT NULL DEFAULT '',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`),
                KEY `tickets_id` (`tickets_id`)",
            // Fin de support (#26) : correspondance explicite image => produit de la source.
            'glpi_plugin_dockerinventory_lifecycleproducts' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `image` varchar(255) NOT NULL DEFAULT '',
                `product` varchar(64) NOT NULL DEFAULT '',
                `is_default` tinyint NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `image` (`image`),
                KEY `product` (`product`)",
            // Cache des cycles de vie d'un produit (une lecture par jour au plus) ; date_success :
            // dernière lecture réussie (données gardées si une lecture échoue ensuite).
            'glpi_plugin_dockerinventory_lifecycles' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `product` varchar(64) NOT NULL DEFAULT '',
                `cycles` mediumtext,
                `error` varchar(64) NOT NULL DEFAULT '',
                `date_checked` timestamp NULL DEFAULT NULL,
                `date_success` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `product` (`product`)",
            // Ticket de fin de support suivi pour chaque service, et la branche qu'il décrit.
            'glpi_plugin_dockerinventory_eoltickets' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `product` varchar(64) NOT NULL DEFAULT '',
                `cycle` varchar(64) NOT NULL DEFAULT '',
                `eol` varchar(16) NOT NULL DEFAULT '',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`),
                KEY `tickets_id` (`tickets_id`)",
            // API retirées de Kubernetes utilisées par des objets du cluster (#201).
            'glpi_plugin_dockerinventory_apimigrations' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `kind` varchar(32) NOT NULL DEFAULT '',
                `namespace` varchar(255) NOT NULL DEFAULT '',
                `name` varchar(255) NOT NULL DEFAULT '',
                `api_version` varchar(64) NOT NULL DEFAULT '',
                `removed_in` varchar(16) NOT NULL DEFAULT '',
                `source` varchar(16) NOT NULL DEFAULT '',
                `manager` varchar(128) NOT NULL DEFAULT '',
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `connection_kind` (`plugin_dockerinventory_connections_id`, `kind`)",
            // Protections des namespaces Kubernetes (#199) : Pod Security et politiques réseau.
            'glpi_plugin_dockerinventory_k8snamespaces' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `name` varchar(255) NOT NULL DEFAULT '',
                `pss_enforce` varchar(32) NOT NULL DEFAULT '',
                `pss_audit` varchar(32) NOT NULL DEFAULT '',
                `pss_warn` varchar(32) NOT NULL DEFAULT '',
                `netpol_read` tinyint NOT NULL DEFAULT '0',
                `netpol_count` int NOT NULL DEFAULT '0',
                `deny_ingress` tinyint NOT NULL DEFAULT '0',
                `deny_egress` tinyint NOT NULL DEFAULT '0',
                `workloads` int NOT NULL DEFAULT '0',
                `uncovered_ingress` mediumtext,
                `uncovered_egress` mediumtext,
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`)",
            // Releases Helm (#88) : une ligne par release et par chart, comparée aux dépôts de charts.
            'glpi_plugin_dockerinventory_helmreleases' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `name` varchar(255) NOT NULL DEFAULT '',
                `namespace` varchar(255) NOT NULL DEFAULT '',
                `chart` varchar(255) NOT NULL DEFAULT '',
                `chart_version` varchar(255) NOT NULL DEFAULT '',
                `app_version` varchar(255) NOT NULL DEFAULT '',
                `latest_version` varchar(255) NOT NULL DEFAULT '',
                `repository` varchar(255) NOT NULL DEFAULT '',
                `check_status` varchar(16) NOT NULL DEFAULT '',
                `date_check` timestamp NULL DEFAULT NULL,
                `last_seen` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `name` (`name`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`)",
            // Ticket de la plateforme suivi pour chaque connexion (#201), et ce qu'il décrit.
            'glpi_plugin_dockerinventory_platformtickets' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `findings` mediumtext,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`),
                KEY `tickets_id` (`tickets_id`)",
            // Harbor (#9) : projets visibles par le compte robot de chaque connexion Harbor.
            'glpi_plugin_dockerinventory_harborprojects' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `project_uid` int NOT NULL DEFAULT '0',
                `name` varchar(255) NOT NULL DEFAULT '',
                `is_public` tinyint NOT NULL DEFAULT '0',
                `repo_count` int NOT NULL DEFAULT '0',
                `is_retired` tinyint NOT NULL DEFAULT '0',
                `last_seen` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `name`)",
            // Harbor (#9) : un artefact par dépôt et par empreinte, tags et résumé de son analyse.
            'glpi_plugin_dockerinventory_harborartifacts' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '1',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `project` varchar(255) NOT NULL DEFAULT '',
                `repository` varchar(255) NOT NULL DEFAULT '',
                `digest` varchar(255) NOT NULL DEFAULT '',
                `child_digests` text,
                `tags` text,
                `artifact_type` varchar(32) NOT NULL DEFAULT '',
                `size` bigint NOT NULL DEFAULT '0',
                `push_time` timestamp NULL DEFAULT NULL,
                `image_created` timestamp NULL DEFAULT NULL,
                `signature` varchar(32) NOT NULL DEFAULT '',
                `scan_status` varchar(16) NOT NULL DEFAULT 'not_scanned',
                `severity` varchar(16) NOT NULL DEFAULT '',
                `scanner` varchar(255) NOT NULL DEFAULT '',
                `scan_time` timestamp NULL DEFAULT NULL,
                `critical` int NOT NULL DEFAULT '0',
                `high` int NOT NULL DEFAULT '0',
                `medium` int NOT NULL DEFAULT '0',
                `low` int NOT NULL DEFAULT '0',
                `other` int NOT NULL DEFAULT '0',
                `total` int NOT NULL DEFAULT '0',
                `fixable` int NOT NULL DEFAULT '0',
                `is_retired` tinyint NOT NULL DEFAULT '0',
                `date_retired` timestamp NULL DEFAULT NULL,
                `last_seen` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_connections_id`, `repository`, `digest`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `digest` (`digest`),
                KEY `severity` (`severity`),
                KEY `is_retired` (`is_retired`)",
            // Détail des vulnérabilités d'un artefact déployé (#92) : une ligne par artefact, remplacée
            // quand son analyse change ; cvss4 : score le plus haut, null s'il n'est pas fourni.
            'glpi_plugin_dockerinventory_harborfindings' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_harborartifacts_id` int {$sign} NOT NULL DEFAULT '0',
                `scan_time` timestamp NULL DEFAULT NULL,
                `findings` mediumtext,
                `truncated` tinyint NOT NULL DEFAULT '0',
                `cvss4` decimal(3,1) DEFAULT NULL,
                `error` varchar(64) NOT NULL DEFAULT '',
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_harborartifacts_id`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`)",
            // Ticket « secret en clair » suivi pour chaque service (#200) : noms des variables au
            // dernier ticket ou suivi (JSON), jamais une valeur.
            'glpi_plugin_dockerinventory_envtickets' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `variables` text,
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`),
                KEY `tickets_id` (`tickets_id`)",
            // Ticket de vulnérabilité suivi pour chaque service, et l'image qu'il décrit.
            'glpi_plugin_dockerinventory_vulntickets' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `digest` varchar(255) NOT NULL DEFAULT '',
                `critical` int NOT NULL DEFAULT '0',
                `high` int NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`),
                KEY `tickets_id` (`tickets_id`)",
            // Changements de version observés par l'import Portainer (#10) : tag, empreinte ou image
            // d'un service qui changent d'un import à l'autre. Journal en lecture seule, jamais purgé
            // automatiquement (preuve de gestion des changements, A.8.32).
            'glpi_plugin_dockerinventory_versionchanges' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `service_name` varchar(255) NOT NULL DEFAULT '',
                `stack_name` varchar(255) NOT NULL DEFAULT '',
                `kind` varchar(16) NOT NULL DEFAULT '',
                `old_image` varchar(255) NOT NULL DEFAULT '',
                `new_image` varchar(255) NOT NULL DEFAULT '',
                `old_tag` varchar(255) NOT NULL DEFAULT '',
                `new_tag` varchar(255) NOT NULL DEFAULT '',
                `old_digest` varchar(255) NOT NULL DEFAULT '',
                `new_digest` varchar(255) NOT NULL DEFAULT '',
                `date_change` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `plugin_dockerinventory_services_id` (`plugin_dockerinventory_services_id`),
                KEY `date_change` (`date_change`)",
            // Exceptions justifiées et datées aux écarts de configuration (#71) : une par service et par écart.
            'glpi_plugin_dockerinventory_hardeningexceptions' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `code` varchar(32) NOT NULL DEFAULT '',
                `justification` text,
                `date_end` date DEFAULT NULL,
                `reminded_date_end` date DEFAULT NULL,
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`, `code`),
                KEY `entities_id` (`entities_id`),
                KEY `users_id` (`users_id`),
                KEY `date_end` (`date_end`)",
            // Analyses d'images importées (#73) : une par entité, image, tag et empreinte.
            'glpi_plugin_dockerinventory_imagescans' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `image` varchar(255) NOT NULL DEFAULT '',
                `image_key` varchar(255) NOT NULL DEFAULT '',
                `tag` varchar(128) NOT NULL DEFAULT '',
                `digest` varchar(80) NOT NULL DEFAULT '',
                `scanner` varchar(16) NOT NULL DEFAULT '',
                `tool` varchar(64) NOT NULL DEFAULT '',
                `tool_version` varchar(32) NOT NULL DEFAULT '',
                `scan_date` timestamp NULL DEFAULT NULL,
                `critical` int NOT NULL DEFAULT '0',
                `high` int NOT NULL DEFAULT '0',
                `medium` int NOT NULL DEFAULT '0',
                `low` int NOT NULL DEFAULT '0',
                `other` int NOT NULL DEFAULT '0',
                `fixable` int NOT NULL DEFAULT '0',
                `total` int NOT NULL DEFAULT '0',
                `findings` mediumtext,
                `is_truncated` tinyint NOT NULL DEFAULT '0',
                `filename` varchar(255) NOT NULL DEFAULT '',
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`entities_id`, `image_key`, `tag`, `digest`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `image_key` (`image_key`),
                KEY `users_id` (`users_id`),
                KEY `scan_date` (`scan_date`)",
            // Alertes d'exécution de Falco (#202), regroupées. priority : rang de FalcoMapper::PRIORITIES (0 : la
            // plus grave). Ni texte de l'alerte ni ligne de commande : ils peuvent contenir un secret.
            'glpi_plugin_dockerinventory_runtimealerts' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `alert_key` char(64) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `link_method` varchar(16) NOT NULL DEFAULT '',
                `rule` varchar(255) NOT NULL DEFAULT '',
                `priority` tinyint NOT NULL DEFAULT '7',
                `source` varchar(64) NOT NULL DEFAULT '',
                `hostname` varchar(255) NOT NULL DEFAULT '',
                `container_uid` varchar(64) NOT NULL DEFAULT '',
                `container_name` varchar(255) NOT NULL DEFAULT '',
                `image` varchar(255) NOT NULL DEFAULT '',
                `namespace` varchar(255) NOT NULL DEFAULT '',
                `pod` varchar(255) NOT NULL DEFAULT '',
                `process` varchar(64) NOT NULL DEFAULT '',
                `user_name` varchar(64) NOT NULL DEFAULT '',
                `tags` varchar(255) NOT NULL DEFAULT '',
                `occurrences` int {$sign} NOT NULL DEFAULT '0',
                `first_date` timestamp NULL DEFAULT NULL,
                `last_date` timestamp NULL DEFAULT NULL,
                `tickets_id` int {$sign} NOT NULL DEFAULT '0',
                `date_creation` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `alert` (`plugin_dockerinventory_connections_id`, `alert_key`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `plugin_dockerinventory_services_id` (`plugin_dockerinventory_services_id`),
                KEY `priority` (`priority`),
                KEY `last_date` (`last_date`),
                KEY `tickets_id` (`tickets_id`),
                KEY `date_creation` (`date_creation`),
                KEY `date_mod` (`date_mod`)",
            // SBOM des images (#77) : un par entité, image, tag et empreinte. licenses : licences distinctes
            // et leur nombre, lues pour les listes ; components : composants, lus image par image.
            'glpi_plugin_dockerinventory_imagesboms' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `image` varchar(255) NOT NULL DEFAULT '',
                `image_key` varchar(255) NOT NULL DEFAULT '',
                `tag` varchar(128) NOT NULL DEFAULT '',
                `digest` varchar(80) NOT NULL DEFAULT '',
                `format` varchar(16) NOT NULL DEFAULT '',
                `format_version` varchar(16) NOT NULL DEFAULT '',
                `tool` varchar(64) NOT NULL DEFAULT '',
                `sbom_date` timestamp NULL DEFAULT NULL,
                `sbom_digest` varchar(80) NOT NULL DEFAULT '',
                `total` int NOT NULL DEFAULT '0',
                `unknown` int NOT NULL DEFAULT '0',
                `licenses` mediumtext,
                `components` mediumtext,
                `is_truncated` tinyint NOT NULL DEFAULT '0',
                `filename` varchar(255) NOT NULL DEFAULT '',
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`entities_id`, `image_key`, `tag`, `digest`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `image_key` (`image_key`),
                KEY `users_id` (`users_id`)",
            // 0.15.0 => exploitation connue (#84) : signaux CISA KEV et EPSS des CVE des analyses
            // importées, refaits depuis les fichiers en cache (ExploitSignal::rebuild()).
            'glpi_plugin_dockerinventory_exploitsignals' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `cve_id` varchar(32) NOT NULL DEFAULT '',
                `is_kev` tinyint NOT NULL DEFAULT '0',
                `kev_date_added` date NULL DEFAULT NULL,
                `kev_due_date` date NULL DEFAULT NULL,
                `kev_ransomware` tinyint NOT NULL DEFAULT '0',
                `kev_name` varchar(255) NOT NULL DEFAULT '',
                `epss` float NULL DEFAULT NULL,
                `epss_percentile` float NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `cve_id` (`cve_id`),
                KEY `is_kev` (`is_kev`)",
            // 0.17.0 => sauvegardes déclarées des volumes (#78) : une par service et par volume.
            'glpi_plugin_dockerinventory_volumebackups' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_services_id` int {$sign} NOT NULL DEFAULT '0',
                `volume` varchar(255) NOT NULL DEFAULT '',
                `backed_up_by` varchar(255) NOT NULL DEFAULT '',
                `date_verified` date DEFAULT NULL,
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`plugin_dockerinventory_services_id`, `volume`),
                KEY `entities_id` (`entities_id`),
                KEY `users_id` (`users_id`)",
            // 0.17.0 => certificats TLS des routes d'entrée (#78) : un par hôte et par port.
            'glpi_plugin_dockerinventory_certificates' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `host` varchar(255) NOT NULL DEFAULT '',
                `port` int NOT NULL DEFAULT '443',
                `subject` varchar(255) NOT NULL DEFAULT '',
                `issuer` varchar(255) NOT NULL DEFAULT '',
                `sans` text,
                `serial` varchar(128) NOT NULL DEFAULT '',
                `date_not_before` timestamp NULL DEFAULT NULL,
                `date_not_after` timestamp NULL DEFAULT NULL,
                `is_self_signed` tinyint NOT NULL DEFAULT '0',
                `error` varchar(32) NOT NULL DEFAULT '',
                `date_check` timestamp NULL DEFAULT NULL,
                `date_success` timestamp NULL DEFAULT NULL,
                `reminded_not_after` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`host`, `port`),
                KEY `entities_id` (`entities_id`),
                KEY `date_not_after` (`date_not_after`)",
            // 0.19.0 => revue des droits Kubernetes (#90) : une ligne par liaison et par sujet, lue
            // sur clic (RbacReader), remplacée à chaque lecture.
            'glpi_plugin_dockerinventory_rbacbindings' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `binding_kind` varchar(32) NOT NULL DEFAULT '',
                `binding_namespace` varchar(255) NOT NULL DEFAULT '',
                `binding_name` varchar(255) NOT NULL DEFAULT '',
                `role_kind` varchar(32) NOT NULL DEFAULT '',
                `role_name` varchar(255) NOT NULL DEFAULT '',
                `role_level` varchar(16) NOT NULL DEFAULT '',
                `role_powers` varchar(255) NOT NULL DEFAULT '',
                `subject_kind` varchar(32) NOT NULL DEFAULT '',
                `subject_name` varchar(255) NOT NULL DEFAULT '',
                `subject_namespace` varchar(255) NOT NULL DEFAULT '',
                `is_default` tinyint NOT NULL DEFAULT '0',
                `subject_known` tinyint NOT NULL DEFAULT '-1',
                `findings` varchar(255) NOT NULL DEFAULT '',
                `severity` varchar(16) NOT NULL DEFAULT '',
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `entities_id` (`entities_id`),
                KEY `severity` (`severity`)",
            // Comptes de service liés à un rôle ou porteurs d'un jeton longue durée (champ `secrets`).
            'glpi_plugin_dockerinventory_rbacaccounts' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `namespace` varchar(255) NOT NULL DEFAULT '',
                `name` varchar(255) NOT NULL DEFAULT '',
                `automount` tinyint NOT NULL DEFAULT '-1',
                `legacy_secrets` int NOT NULL DEFAULT '0',
                `level` varchar(16) NOT NULL DEFAULT '',
                `bindings` int NOT NULL DEFAULT '0',
                `is_default` tinyint NOT NULL DEFAULT '0',
                `findings` varchar(255) NOT NULL DEFAULT '',
                `severity` varchar(16) NOT NULL DEFAULT '',
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `entities_id` (`entities_id`),
                KEY `severity` (`severity`)",
            // 0.19.0 => revue des accès Portainer (#81) : une ligne par utilisateur et par serveur,
            // lue sur clic (PortainerAccessReader), remplacée à chaque lecture. Ni mot de passe ni
            // jeton : seulement le nombre de jetons d'API et leur dernière utilisation.
            'glpi_plugin_dockerinventory_portainerusers' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `portainer_id` int {$sign} NOT NULL DEFAULT '0',
                `username` varchar(255) NOT NULL DEFAULT '',
                `role` varchar(16) NOT NULL DEFAULT '',
                `is_initial_admin` tinyint NOT NULL DEFAULT '0',
                `is_local` tinyint NOT NULL DEFAULT '0',
                `teams` text,
                `environments` mediumtext,
                `environments_count` int NOT NULL DEFAULT '0',
                `tokens` int NOT NULL DEFAULT '-1',
                `tokens_idle` int NOT NULL DEFAULT '0',
                `token_last_used` timestamp NULL DEFAULT NULL,
                `findings` varchar(255) NOT NULL DEFAULT '',
                `severity` varchar(16) NOT NULL DEFAULT '',
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `entities_id` (`entities_id`),
                KEY `severity` (`severity`)",
            // #75 => bancs de conformité importés (Docker Bench, kube-bench, Kubescape) : chaque dépôt
            // est gardé ; sections : contrôles lus, en JSON.
            'glpi_plugin_dockerinventory_benchmarks' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `tool` varchar(16) NOT NULL DEFAULT '',
                `tool_version` varchar(32) NOT NULL DEFAULT '',
                `benchmark` varchar(255) NOT NULL DEFAULT '',
                `scope` varchar(128) NOT NULL DEFAULT '',
                `target_name` varchar(255) NOT NULL DEFAULT '',
                `plugin_dockerinventory_connections_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_nodes_id` int {$sign} NOT NULL DEFAULT '0',
                `scan_date` timestamp NULL DEFAULT NULL,
                `passed` int NOT NULL DEFAULT '0',
                `failed` int NOT NULL DEFAULT '0',
                `unchecked` int NOT NULL DEFAULT '0',
                `sections` mediumtext,
                `filename` varchar(255) NOT NULL DEFAULT '',
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `name` (`name`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `plugin_dockerinventory_connections_id` (`plugin_dockerinventory_connections_id`),
                KEY `plugin_dockerinventory_nodes_id` (`plugin_dockerinventory_nodes_id`),
                KEY `users_id` (`users_id`)",
            // #74 => fichiers de résultats Nuclei importés : date du scan, compteurs, cibles déclarées.
            'glpi_plugin_dockerinventory_nucleiscans' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `date_begin` timestamp NULL DEFAULT NULL,
                `date_end` timestamp NULL DEFAULT NULL,
                `findings` int NOT NULL DEFAULT '0',
                `created` int NOT NULL DEFAULT '0',
                `resolved` int NOT NULL DEFAULT '0',
                `tested` int NOT NULL DEFAULT '0',
                `invalid` int NOT NULL DEFAULT '0',
                `unreachable` int NOT NULL DEFAULT '0',
                `scope` mediumtext,
                `users_id` int {$sign} NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                KEY `name` (`name`),
                KEY `entities_id` (`entities_id`),
                KEY `is_recursive` (`is_recursive`),
                KEY `users_id` (`users_id`),
                KEY `date_end` (`date_end`)",
            // Constats Nuclei : un par entité, cible, modèle et détecteur du modèle (finding_key).
            'glpi_plugin_dockerinventory_nucleifindings' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `name` varchar(255) NOT NULL DEFAULT '',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `is_recursive` tinyint NOT NULL DEFAULT '0',
                `finding_key` varchar(64) NOT NULL DEFAULT '',
                `target` varchar(600) NOT NULL DEFAULT '',
                `template_id` varchar(255) NOT NULL DEFAULT '',
                `template_url` varchar(512) NOT NULL DEFAULT '',
                `template_type` varchar(32) NOT NULL DEFAULT '',
                `matcher` varchar(255) NOT NULL DEFAULT '',
                `severity` varchar(16) NOT NULL DEFAULT '',
                `cves` varchar(255) NOT NULL DEFAULT '',
                `host` varchar(255) NOT NULL DEFAULT '',
                `ip` varchar(45) NOT NULL DEFAULT '',
                `port` int NOT NULL DEFAULT '0',
                `scheme` varchar(16) NOT NULL DEFAULT '',
                `path` varchar(255) NOT NULL DEFAULT '',
                `description` text,
                `remediation` text,
                `date_first` timestamp NULL DEFAULT NULL,
                `date_last` timestamp NULL DEFAULT NULL,
                `date_resolved` timestamp NULL DEFAULT NULL,
                `proof` varchar(16) NOT NULL DEFAULT '',
                `plugin_dockerinventory_nucleiscans_id_first` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_nucleiscans_id` int {$sign} NOT NULL DEFAULT '0',
                `plugin_dockerinventory_nucleiscans_id_resolved` int {$sign} NOT NULL DEFAULT '0',
                `grc_finding` int NOT NULL DEFAULT '0',
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `unicity` (`entities_id`, `finding_key`),
                KEY `name` (`name`),
                KEY `is_recursive` (`is_recursive`),
                KEY `severity` (`severity`),
                KEY `date_resolved` (`date_resolved`),
                KEY `plugin_dockerinventory_nucleiscans_id_first` (`plugin_dockerinventory_nucleiscans_id_first`),
                KEY `plugin_dockerinventory_nucleiscans_id` (`plugin_dockerinventory_nucleiscans_id`),
                KEY `plugin_dockerinventory_nucleiscans_id_resolved`
                    (`plugin_dockerinventory_nucleiscans_id_resolved`)",
            // Récapitulatif périodique (#86) : constats déjà annoncés, une ligne par entité.
            'glpi_plugin_dockerinventory_digests' => "
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `known` mediumtext,
                `date_last` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                `date_creation` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `entities_id` (`entities_id`)",
        ];

        $created = [];
        foreach ($definitions as $table => $columns) {
            if (!$DB->tableExists($table, false)) {
                $DB->doQuery("CREATE TABLE `{$table}` ({$columns}) {$options}");
                $created[] = $table;
            }
        }

        return $created;
    }

    /**
     * Mise à jour d'une installation existante (0.1.0 : connexions Portainer seulement ; 0.2.0 :
     * sans l'hôte du registre des connexions Harbor ni les réglages des tickets ; le cache des
     * registres et le suivi des tickets sont des tables créées plus haut).
     */
    private function migrate(Migration $migration): void
    {
        global $DB;

        $table = Connection::getTable();
        $migration->addField($table, 'type', "varchar(32) NOT NULL DEFAULT 'portainer'", ['after' => 'is_active']);
        $migration->addField($table, 'username', "varchar(255) NOT NULL DEFAULT ''", ['after' => 'url']);
        $migration->addField($table, 'registry_host', "varchar(255) NOT NULL DEFAULT ''", ['after' => 'api_key']);
        // 0.7.0 => connexions Kubernetes (#31) : certificat d'autorité, namespaces ignorés.
        $migration->addField($table, 'ca_certificate', 'text', ['after' => 'registry_host']);
        $migration->addField($table, 'k8s_excluded_namespaces', 'text', ['after' => 'ca_certificate']);
        // Tickets de mise à jour (désactivés par défaut).
        $sign = DBConnection::getDefaultPrimaryKeySignOption();
        $ticketFields = [
            'ticket_enabled'            => "tinyint NOT NULL DEFAULT '0'",
            'ticket_threshold'          => "varchar(16) NOT NULL DEFAULT 'major'",
            'ticket_itilcategories_id'  => "int {$sign} NOT NULL DEFAULT '0'",
            'ticket_groups_id'          => "int {$sign} NOT NULL DEFAULT '0'",
            'ticket_tickettemplates_id' => "int {$sign} NOT NULL DEFAULT '0'",
            // 0.4.0 => tickets de fin de support (#26), désactivés par défaut.
            'ticket_eol_enabled'        => "tinyint NOT NULL DEFAULT '0'",
            'ticket_eol_days'           => "int NOT NULL DEFAULT '90'",
            // 0.5.0 => tickets de vulnérabilité (#9), désactivés par défaut.
            'ticket_vuln_enabled'       => "tinyint NOT NULL DEFAULT '0'",
            'ticket_vuln_severity'      => "varchar(16) NOT NULL DEFAULT 'critical'",
        ];
        $after = 'applianceenvironments_id';
        foreach ($ticketFields as $field => $definition) {
            $migration->addField($table, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        // 0.5.0 => dernière lecture de l'API de Harbor (#9), à côté de celle des registres.
        $after = 'last_import_report';
        foreach (
            [
                'last_scan_date'   => 'timestamp NULL DEFAULT NULL',
                'last_scan_status' => "tinyint NOT NULL DEFAULT '0'",
                'last_scan_report' => 'text',
            ] as $field => $definition
        ) {
            $migration->addField($table, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        // 0.7.0 => date du dernier import réussi (#10), preuve de fraîcheur de l'inventaire.
        $hadSuccessDate = $DB->fieldExists($table, 'last_success_date', false);
        $migration->addField($table, 'last_success_date', 'timestamp NULL DEFAULT NULL', [
            'after' => 'last_import_report',
        ]);
        // 0.19.0 => revue des droits Kubernetes (#90) : dernière lecture des droits.
        $after = 'last_scan_report';
        foreach (
            [
                'last_rbac_date'   => 'timestamp NULL DEFAULT NULL',
                'last_rbac_status' => "tinyint NOT NULL DEFAULT '0'",
                'last_rbac_report' => 'text',
            ] as $field => $definition
        ) {
            $migration->addField($table, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        // 0.24.0 => rapports de Trivy Operator (#89) : lecture à chaque import (désactivée par défaut)
        // et dernière lecture des rapports.
        $after = 'last_rbac_report';
        foreach (
            [
                'last_trivy_date'   => 'timestamp NULL DEFAULT NULL',
                'last_trivy_status' => "tinyint NOT NULL DEFAULT '0'",
                'last_trivy_report' => 'mediumtext',
            ] as $field => $definition
        ) {
            $migration->addField($table, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        $migration->addField($table, 'k8s_trivy_operator', "tinyint NOT NULL DEFAULT '0'", [
            'after' => 'k8s_excluded_namespaces',
        ]);
        // 0.26.0 => version du serveur Kubernetes (#201), remplie au prochain import.
        $migration->addField($table, 'k8s_server_version', "varchar(64) NOT NULL DEFAULT ''", [
            'after' => 'k8s_trivy_operator',
        ]);
        // 0.32.0 => modèles de conteneurs de Proxmox VE (#82), lus au prochain import.
        $migration->addField($table, 'pve_templates', 'text', ['after' => 'k8s_server_version']);
        // 0.33.0 => dépôts de charts Helm (#88), aucun par défaut.
        $migration->addField($table, 'helm_repositories', 'text', ['after' => 'pve_templates']);
        // 0.33.0 => détail des vulnérabilités de Harbor (#92), désactivé par défaut.
        $migration->addField($table, 'harbor_details', "tinyint NOT NULL DEFAULT '0'", ['after' => 'registry_host']);
        // 0.34.0 => SBOM produits par Harbor (#77), désactivé par défaut.
        $migration->addField($table, 'harbor_sbom', "tinyint NOT NULL DEFAULT '0'", ['after' => 'harbor_details']);
        // 0.25.0 => secrets en clair dans les variables d'environnement (#200), désactivé par défaut.
        $migration->addField($table, 'check_env_variables', "tinyint NOT NULL DEFAULT '0'", ['after' => 'allow_http']);
        // 0.33.0 => consommation comparée aux réservations (#93), désactivée par défaut.
        $migration->addField($table, 'measure_usage', "tinyint NOT NULL DEFAULT '0'", [
            'after' => 'check_env_variables',
        ]);
        // 0.34.0 => alertes d'exécution de Falco (#202) : priorité la moins grave lue, durée de conservation,
        // priorité à partir de laquelle un ticket est proposé (-1 : jamais), point de reprise.
        $after = 'measure_usage';
        foreach (
            [
                'falco_priority'        => "tinyint NOT NULL DEFAULT '4'",
                'falco_retention'       => "smallint NOT NULL DEFAULT '30'",
                'falco_ticket_priority' => "tinyint NOT NULL DEFAULT '-1'",
                'falco_cursor'          => 'mediumtext',
            ] as $field => $definition
        ) {
            $migration->addField($table, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        // 0.35.0 => certificat client d'un moteur Docker (#79) ; sa clé privée est dans `api_key`, chiffrée.
        $migration->addField($table, 'client_certificate', 'text', ['after' => 'ca_certificate']);
        $migration->addKey($table, 'type');
        $migration->migrationOneTable($table);
        if (!$hadSuccessDate) {
            $this->initSuccessDates();
        }

        $this->migrateStandaloneHosts($migration);
        $this->migrateAddressParts($migration);

        // 0.16.0 => rappel avant l'expiration d'une exception (#99) : date de fin déjà rappelée.
        $exceptions = HardeningException::getTable();
        $migration->addField($exceptions, 'reminded_date_end', 'date DEFAULT NULL', ['after' => 'date_end']);
        $migration->migrationOneTable($exceptions);

        // 0.17.0 => volumes sans sauvegarde déclarée (#78), calculés pour les services existants.
        $services = Service::getTable();
        if (!$DB->fieldExists($services, 'volumes_unbacked', false)) {
            $migration->addField($services, 'volumes_unbacked', "int NOT NULL DEFAULT '0'", ['after' => 'hardening']);
            $migration->migrationOneTable($services);
            $rows = $DB->request(['SELECT' => ['id'], 'FROM' => $services, 'WHERE' => ['NOT' => ['volumes' => null]]]);
            foreach ($rows as $row) {
                VolumeBackup::refreshService((int) $row['id']);
            }
        }

        // 0.31.0 => dérive entre la stack déclarée et ce qui tourne, environnement lu sur les étiquettes
        // (#87) : « non vérifié » jusqu'au prochain import.
        $driftFields = [
            'drift_status'      => "varchar(16) NOT NULL DEFAULT 'unverified'",
            'drift'             => 'text',
            'environment_label' => "varchar(64) NOT NULL DEFAULT ''",
            // 0.33.0 => réservations et limites (#93), lues au prochain import.
            'resources'         => 'text',
            'sizing_status'     => "varchar(16) NOT NULL DEFAULT ''",
            'limits_status'     => "varchar(16) NOT NULL DEFAULT ''",
            // 0.32.0 => conteneurs LXC de Proxmox VE (#82) : système, ordinateur du conteneur, détail.
            'os_name'           => "varchar(64) NOT NULL DEFAULT ''",
            'os_version'        => "varchar(32) NOT NULL DEFAULT ''",
            'os_product'        => "varchar(64) NOT NULL DEFAULT ''",
            'computers_id'      => "int {$sign} NOT NULL DEFAULT '0'",
            'lxc'               => 'text',
        ];
        $after = 'volumes_unbacked';
        foreach ($driftFields as $field => $definition) {
            $migration->addField($services, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        $migration->addKey($services, 'computers_id');
        $migration->migrationOneTable($services);
        $migration->addField(InventoryStore::STACKS_TABLE, 'missing_services', 'text', ['after' => 'appliances_id']);
        $migration->migrationOneTable(InventoryStore::STACKS_TABLE);

        // 0.24.0 => analyses lues dans un cluster par Trivy Operator (#89) : connexion d'origine,
        // 0 pour un rapport déposé.
        $scans = ImageScan::getTable();
        $migration->addField($scans, 'plugin_dockerinventory_connections_id', "int {$sign} NOT NULL DEFAULT '0'", [
            'after' => 'users_id',
        ]);
        $migration->addKey($scans, 'plugin_dockerinventory_connections_id');
        $migration->migrationOneTable($scans);

        // 0.22.0 => âge des images (#91) : date de construction relevée par Portainer (hôtes
        // autonomes), WUD et Harbor ; remplie au prochain import de chaque source.
        foreach (
            [
                Service::getTable()        => 'digest',
                ImageVersion::getTable()   => 'deployed_digest',
                HarborArtifact::getTable() => 'push_time',
            ] as $ageTable => $ageAfter
        ) {
            $migration->addField($ageTable, 'image_created', 'timestamp NULL DEFAULT NULL', ['after' => $ageAfter]);
            $migration->migrationOneTable($ageTable);
        }

        // 0.31.0 => signature des images dans Harbor (#76) : vide (non vérifiée) jusqu'à la prochaine lecture.
        $artifacts = HarborArtifact::getTable();
        $migration->addField($artifacts, 'signature', "varchar(32) NOT NULL DEFAULT ''", ['after' => 'image_created']);
        $migration->migrationOneTable($artifacts);
    }

    /**
     * Connexions existantes : leur dernier import, s'il a réussi (même en partie), est le dernier réussi connu.
     */
    private function initSuccessDates(): void
    {
        global $DB;

        $table = Connection::getTable();
        foreach (
            $DB->request([
                'SELECT' => ['id', 'last_import_date'],
                'FROM'   => $table,
                'WHERE'  => [
                    'NOT' => ['last_import_date' => null],
                    'last_import_status' => Connection::SUCCESS_STATUSES,
                ],
            ]) as $row
        ) {
            $DB->update($table, ['last_success_date' => $row['last_import_date']], ['id' => (int) $row['id']]);
        }
    }

    /**
     * Adresse des sources en champs séparés (#143) : hôte, port et chemin de base déduits
     * de l'adresse complète enregistrée, pour les connexions qui ne les ont pas encore (relancer la
     * mise à jour ne change plus rien). `allow_http` ne vaut plus 1 que pour une adresse en http :
     * c'est désormais le choix du protocole. Une adresse illisible est laissée telle quelle (le
     * formulaire demandera de la saisir à nouveau).
     */
    private function migrateAddressParts(Migration $migration): void
    {
        global $DB;

        $table = Connection::getTable();
        $migration->addField($table, 'host', "varchar(255) NOT NULL DEFAULT ''", ['after' => 'url']);
        $migration->addField($table, 'port', "int NOT NULL DEFAULT '0'", ['after' => 'host']);
        $migration->addField($table, 'base_path', "varchar(255) NOT NULL DEFAULT ''", ['after' => 'port']);
        $migration->migrationOneTable($table);

        $rows = $DB->request([
            'SELECT' => ['id', 'url'],
            'FROM'   => $table,
            'WHERE'  => ['host' => '', 'NOT' => ['url' => '']],
        ]);
        foreach ($rows as $row) {
            $parts = ServerAddress::split((string) $row['url']);
            if ($parts === null) {
                continue;
            }
            $DB->update($table, [
                'host'       => $parts['host'],
                'port'       => $parts['port'],
                'base_path'  => $parts['base_path'],
                'allow_http' => $parts['http'] ? 1 : 0,
            ], ['id' => (int) $row['id']]);
        }
    }

    /**
     * 0.3.0 => hôtes Docker autonomes et stacks Compose (#25) : nature des stacks et des services,
     * projet Compose sans stack Portainer, identifiants de service plus longs, état, politique de
     * redémarrage, volumes et conteneurs des services. Les lignes existantes sont des stacks et
     * services Swarm (valeur par défaut de `kind`).
     */
    private function migrateStandaloneHosts(Migration $migration): void
    {
        global $DB;

        $stacks = 'glpi_plugin_dockerinventory_stacks';
        if (!$DB->fieldExists($stacks, 'compose_project', false)) {
            $migration->addField($stacks, 'kind', "varchar(16) NOT NULL DEFAULT 'swarm'", ['after' => 'stack_uid']);
            $migration->addField($stacks, 'compose_project', "varchar(255) NOT NULL DEFAULT ''", ['after' => 'kind']);
            // Un projet Compose déployé hors Portainer n'a pas d'identifiant de stack (0) : la clé
            // d'unicité comprend l'environnement et le projet.
            $migration->dropKey($stacks, 'unicity');
            $migration->migrationOneTable($stacks);
            $migration->addKey(
                $stacks,
                ['plugin_dockerinventory_connections_id', 'stack_uid', 'endpoint_uid', 'compose_project'],
                'unicity',
                'UNIQUE'
            );
            $migration->migrationOneTable($stacks);
        }

        $services = Service::getTable();
        $migration->changeField($services, 'service_uid', 'service_uid', "varchar(255) NOT NULL DEFAULT ''");
        $migration->addField($services, 'kind', "varchar(16) NOT NULL DEFAULT 'swarm'", ['after' => 'service_uid']);
        $after = 'secrets';
        foreach (
            [
                'volumes'         => 'text',
                'state'           => "varchar(64) NOT NULL DEFAULT ''",
                'restart_policy'  => "varchar(64) NOT NULL DEFAULT ''",
                'container_uids'  => 'text',
                'container_names' => 'text',
                // Routes Traefik, ingress et services Kubernetes exposés (JSON, #72).
                'routes'          => 'text',
                // Configuration à risque lue à l'import (JSON, #71) ; NULL tant que rien n'est analysé.
                'hardening'       => 'text',
            ] as $field => $definition
        ) {
            $migration->addField($services, $field, $definition, ['after' => $after]);
            $after = $field;
        }
        $migration->addKey($services, 'kind');
        $migration->migrationOneTable($services);
    }

    /**
     * Premier accès : lecture des services pour les profils qui administrent déjà la configuration
     * de GLPI (super-administrateur). Les autres profils se règlent dans l'onglet du plugin.
     */
    private function grantReadToAdministrators(): void
    {
        $this->grantToAdministrators([Service::RIGHTNAME => READ]);
    }

    /**
     * @param array<string, int> $rights Droit => valeur, pour les profils qui modifient la configuration.
     */
    private function grantToAdministrators(array $rights): void
    {
        global $DB;

        foreach ($DB->request(['FROM' => 'glpi_profilerights', 'WHERE' => ['name' => 'config']]) as $row) {
            if (((int) $row['rights'] & UPDATE) === UPDATE) {
                ProfileRight::updateProfileRights((int) $row['profiles_id'], $rights);
            }
        }
    }

    /**
     * @param class-string<\CommonDBTM> $itemtype
     * @param list<int> $columns
     */
    private function installDisplayPreferences(string $itemtype, array $columns): void
    {
        global $DB;

        $hasInterface = $DB->fieldExists(DisplayPreference::getTable(), 'interface');
        foreach ($columns as $rank => $num) {
            $DB->insert(DisplayPreference::getTable(), [
                'itemtype' => $itemtype,
                'num'      => $num,
                'rank'     => $rank + 1,
                'users_id' => 0,
            ] + ($hasInterface ? ['interface' => 'central'] : []));
        }
    }

    /**
     * 0.29.0 => colonne « Score de santé » (#83), 0.31.0 => colonne « Dérive » (#87), ajoutées une seule
     * fois à l'affichage par défaut de la liste des services : retirées ensuite par l'administrateur,
     * elles ne reviennent pas.
     */
    private function addServiceColumn(string $flag, int $option): void
    {
        global $DB;

        if ((Config::getConfigurationValues(Settings::CONTEXT, [$flag])[$flag] ?? '') !== '') {
            return;
        }
        Config::setConfigurationValues(Settings::CONTEXT, [$flag => '1']);
        $table = DisplayPreference::getTable();
        $criteria = ['itemtype' => Service::class, 'users_id' => 0];
        $ranks = [];
        foreach ($DB->request(['FROM' => $table, 'WHERE' => $criteria]) as $row) {
            if ((int) $row['num'] === $option) {
                return;
            }
            $ranks[] = (int) $row['rank'];
        }
        if ($ranks !== []) {
            $DB->insert($table, $criteria + ['num' => $option, 'rank' => max($ranks) + 1]
                + ($DB->fieldExists($table, 'interface') ? ['interface' => 'central'] : []));
        }
    }

    /**
     * Lignes des tables du cœur qui désignent un type d'objet du plugin (préférences d'affichage,
     * recherches enregistrées, historique...) : toutes les colonnes itemtype/itemtype_link.
     */
    private function deleteCoreRowsOfPluginItemtypes(): void
    {
        global $DB;

        $like = addcslashes('GlpiPlugin\\Dockerinventory\\', '\\') . '%';
        $columns = $DB->request([
            'SELECT' => ['TABLE_NAME', 'COLUMN_NAME'],
            'FROM'   => 'information_schema.COLUMNS',
            'WHERE'  => [
                'TABLE_SCHEMA' => $DB->dbdefault,
                'COLUMN_NAME'  => ['itemtype', 'itemtype_link'],
                ['NOT' => ['TABLE_NAME' => ['LIKE', 'glpi\_plugin\_%']]],
            ],
        ]);
        foreach ($columns as $column) {
            $DB->delete($column['TABLE_NAME'], [$column['COLUMN_NAME'] => ['LIKE', $like]]);
        }
    }
}

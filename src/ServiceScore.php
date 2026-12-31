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

use DbUtils;
use GlpiPlugin\Dockerinventory\Falco\FalcoMapper;
use GlpiPlugin\Dockerinventory\Harbor\HarborLinker;
use GlpiPlugin\Dockerinventory\Harbor\HarborMapper;
use GlpiPlugin\Dockerinventory\Lifecycle\CycleMatcher;
use GlpiPlugin\Dockerinventory\Lifecycle\LifecycleChecker;
use GlpiPlugin\Dockerinventory\Score\HealthScore;
use GlpiPlugin\Dockerinventory\Score\ScoreSettings;
use GlpiPlugin\Dockerinventory\Version\VersionComparator;
use GlpiPlugin\Dockerinventory\Version\VersionLinker;

/**
 * Score de santé A à F des services et des applications (#83), calculé à chaque affichage à partir de
 * ce que le plugin a déjà relevé : analyses importées, catalogue KEV et vulnérabilités Harbor, fin de
 * support, écart de version, registres maîtrisés, tag, alertes
 * d'exécution (#202). Aucun appel extérieur, aucune écriture. La
 * règle de calcul est dans Score\HealthScore.
 *
 * Rien n'est enregistré : une note dépend de données (analyses, versions) dont l'entité peut différer
 * de celle du service. Calculée pour la personne connectée, elle ne tient compte que de ce qu'elle peut lire.
 *
 * Les données sont lues par lots (nombre de requêtes indépendant du nombre de services).
 *
 * @phpstan-import-type Result from HealthScore
 * @phpstan-type Facts array{levels: array<string, string>, values: array<string, string>,
 *     reasons: array<string, string>}
 * @phpstan-type ServiceResult array{grade: string, score: int|null, coverage: int, capped: bool,
 *     criteria: array<string, array{level: string, state: string, weight: int, loss: int, points: float}>,
 *     values: array<string, string>, reasons: array<string, string>, name: string, stack_name: string}
 */
final class ServiceScore
{
    /** Option de recherche des services (colonne « Score de santé »). */
    public const SEARCH_OPTION = 23;

    /** Services les moins bien notés rappelés au-dessus de la liste. */
    public const WORST_LIMIT = 5;

    private const REASON_NO_IMAGE = 'no_image';
    private const REASON_NO_SCAN = 'no_scan';
    private const REASON_STALE_SCAN = 'stale_scan';
    private const REASON_NOT_CHECKED = 'not_checked';
    private const REASON_UNTRACKABLE = 'untrackable';
    private const REASON_NO_MANAGED_REGISTRY = 'no_managed_registry';
    private const REASON_NO_TAG = 'no_tag';
    private const REASON_NO_ALERT = 'no_alert';

    /** @var array<int, ServiceResult>|null Services visibles, lus une fois par requête. */
    private static ?array $all = null;

    public static function getTypeName(int $nb = 0): string
    {
        return __('Score de santé', 'dockerinventory');
    }

    public static function getIcon(): string
    {
        return 'ti ti-heartbeat';
    }

    public static function resetCache(): void
    {
        self::$all = null;
        ScoreSettings::reset();
    }

    /**
     * Score de chaque service actif que la personne connectée peut lire ; les autres sont absents.
     *
     * @param array<int, array<string, mixed>> $rows Lignes complètes de la table des services, par identifiant.
     * @return array<int, ServiceResult>
     */
    public static function forServices(array $rows): array
    {
        $service = new Service();
        $services = [];
        foreach ($rows as $id => $row) {
            if ((bool) ($row['is_retired'] ?? false)) {
                continue;
            }
            // can() avec la ligne déjà lue : pas de requête par service.
            $service->getFromResultSet($row);
            if ($service->can($id, READ)) {
                $services[$id] = $row;
            }
        }
        if ($services === []) {
            return [];
        }
        $versions = self::versions(array_keys($services));
        $scans = ImageScan::vulnerabilitySignals($services);
        HarborArtifact::preload($services);
        $managed = HarborArtifact::managedHosts();
        $settings = ScoreSettings::get();
        $runtime = RuntimeAlert::recentByService(array_keys($services));
        $results = [];
        foreach ($services as $id => $row) {
            $facts = self::facts($row, $versions[$id] ?? [], $scans[$id] ?? null, $managed, $runtime[$id] ?? null);
            $results[$id] = HealthScore::evaluate($facts['levels'], $settings) + [
                'values'     => $facts['values'],
                'reasons'    => $facts['reasons'],
                'name'       => (string) ($row['name'] ?? ''),
                'stack_name' => (string) ($row['stack_name'] ?? ''),
            ];
        }

        return $results;
    }

    /**
     * Scores de tous les services actifs des entités actives (liste des services).
     *
     * @return array<int, ServiceResult>
     */
    public static function all(): array
    {
        global $DB;

        if (self::$all === null) {
            $rows = [];
            foreach (
                $DB->request([
                    'SELECT' => [
                        'id', 'name', 'stack_name', 'entities_id', 'is_recursive', 'is_retired',
                        'image', 'tag', 'digest',
                    ],
                    'FROM'   => Service::getTable(),
                    'WHERE'  => ['is_retired' => 0]
                        + (new DbUtils())->getEntitiesRestrictCriteria(Service::getTable(), '', '', true),
                    'ORDER'  => ['stack_name', 'name'],
                ]) as $row
            ) {
                $rows[(int) $row['id']] = $row;
            }
            self::$all = self::forServices($rows);
        }

        return self::$all;
    }

    /**
     * Lignes de version des services, de l'écart le plus grave au moins grave.
     *
     * @param list<int> $ids
     * @return array<int, list<array<string, mixed>>>
     */
    private static function versions(array $ids): array
    {
        $versions = [];
        foreach (ImageVersion::fetch(['v.plugin_dockerinventory_services_id' => $ids]) as $row) {
            $versions[(int) $row['plugin_dockerinventory_services_id']][] = $row;
        }

        return $versions;
    }

    /**
     * Niveau constaté de chaque critère, valeur à afficher, ou raison de l'absence de donnée.
     *
     * @param array<string, mixed> $row Service.
     * @param list<array<string, mixed>> $versions
     * @param array{critical: int, high: int, medium: int, low: int, total: int, kev: int, date: string}|null $scan
     * @param list<string> $managed
     * @param array{priority: int, date: string}|null $runtime Alerte d'exécution récente la plus grave.
     * @return Facts
     */
    private static function facts(
        array $row,
        array $versions,
        ?array $scan,
        array $managed,
        ?array $runtime
    ): array {
        $image = (string) ($row['image'] ?? '');
        if ($image === '') {
            return [
                'levels'  => [],
                'values'  => [],
                'reasons' => array_fill_keys(array_keys(HealthScore::LOSS), self::REASON_NO_IMAGE),
            ];
        }
        $tag = (string) ($row['tag'] ?? '');
        $provenance = HarborLinker::provenance($image, $managed);
        $checks = [
            HealthScore::VULNERABILITIES => self::vulnerabilities($row, $scan),
            HealthScore::EOL             => self::endOfLife($image, $tag, $versions),
            HealthScore::VERSION         => self::versionGap($versions),
            HealthScore::REGISTRY        => $provenance === HarborLinker::PROVENANCE_UNKNOWN
                ? ['', '', self::REASON_NO_MANAGED_REGISTRY]
                : [$provenance, HarborLinker::imageHost($image), ''],
            HealthScore::TAG             => self::tag($tag, (string) ($row['digest'] ?? '')),
            HealthScore::RUNTIME         => $runtime === null ? ['', '', self::REASON_NO_ALERT] : [
                strtolower(FalcoMapper::PRIORITIES[$runtime['priority']] ?? ''),
                \Html::convDateTime($runtime['date']),
                '',
            ],
        ];

        return [
            'levels'  => array_map(static fn (array $check): string => $check[0], $checks),
            'values'  => array_map(static fn (array $check): string => $check[1], $checks),
            'reasons' => array_map(static fn (array $check): string => $check[2], $checks),
        ];
    }

    /**
     * Pire résultat entre l'analyse importée et celle de Harbor. Une analyse de plus de
     * ImageScan::STALE_DAYS jours ne compte que si elle montre une faille haute, critique ou exploitée.
     *
     * @param array<string, mixed> $row
     * @param array{critical: int, high: int, medium: int, low: int, total: int, kev: int, date: string}|null $scan
     * @return array{string, string, string} Niveau, valeur, raison de l'absence.
     */
    private static function vulnerabilities(array $row, ?array $scan): array
    {
        $analyses = [];
        if ($scan !== null) {
            $analyses[] = $scan;
        }
        $artifact = HarborArtifact::linkService([
            'image'       => (string) $row['image'],
            'tag'         => (string) ($row['tag'] ?? ''),
            'digest'      => (string) ($row['digest'] ?? ''),
            'entities_id' => (int) ($row['entities_id'] ?? 0),
        ])['artifact'];
        if ($artifact !== null && $artifact['scan_status'] === HarborMapper::STATUS_SUCCESS) {
            $analyses[] = [
                'critical' => (int) $artifact['critical'],
                'high'     => (int) $artifact['high'],
                'medium'   => (int) $artifact['medium'],
                'low'      => (int) $artifact['low'],
                'total'    => (int) $artifact['total'],
                'kev'      => 0,
                'date'     => (string) ($artifact['scan_time'] ?? ''),
            ];
        }
        $losses = HealthScore::LOSS[HealthScore::VULNERABILITIES];
        $best = ['', '', $analyses === [] ? self::REASON_NO_SCAN : self::REASON_STALE_SCAN];
        foreach ($analyses as $analysis) {
            $level = self::vulnerabilityLevel($analysis);
            $serious = in_array($level, [
                HealthScore::LEVEL_KEV, HarborMapper::SEVERITY_CRITICAL, HarborMapper::SEVERITY_HIGH,
            ], true);
            if (!$serious && self::isStale($analysis['date'])) {
                continue;
            }
            if ($best[0] === '' || $losses[$level] > $losses[$best[0]]) {
                $best = [$level, '', ''];
            }
        }

        return $best;
    }

    /**
     * @param array{critical: int, high: int, medium: int, low: int, total: int, kev: int, date: string} $analysis
     */
    private static function vulnerabilityLevel(array $analysis): string
    {
        if ($analysis['kev'] > 0) {
            return HealthScore::LEVEL_KEV;
        }
        $severity = HarborMapper::severity([
            'critical' => $analysis['critical'], 'high' => $analysis['high'],
            'medium' => $analysis['medium'], 'low' => $analysis['low'],
        ]);

        // Vulnérabilités de gravité inconnue ou négligeable : comptées comme basses, jamais comme absentes.
        return $severity === HarborMapper::SEVERITY_NONE && $analysis['total'] > 0
            ? HarborMapper::SEVERITY_LOW : $severity;
    }

    private static function isStale(string $date): bool
    {
        $now = strtotime((string) ($_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')));

        return $date === '' || $now - strtotime($date) > ImageScan::STALE_DAYS * DAY_TIMESTAMP;
    }

    /**
     * Fin de support de la version déployée (comme l'onglet Versions), sinon de l'image du service.
     *
     * @param list<array<string, mixed>> $versions
     * @return array{string, string, string}
     */
    private static function endOfLife(string $image, string $tag, array $versions): array
    {
        $checker = LifecycleChecker::current();
        $worst = $checker->evaluate($image, $tag);
        foreach ($versions as $version) {
            $evaluation = $checker->evaluate((string) $version['image'], (string) $version['deployed_tag']);
            if (CycleMatcher::severity($evaluation['status']) < CycleMatcher::severity($worst['status'])) {
                $worst = $evaluation;
            }
        }
        if ($worst['status'] === CycleMatcher::STATUS_UNKNOWN) {
            return ['', '', $worst['reason']];
        }

        return [$worst['status'], trim($worst['product'] . ' ' . $worst['cycle']), ''];
    }

    /**
     * @param list<array<string, mixed>> $versions De l'écart le plus grave au moins grave.
     * @return array{string, string, string}
     */
    private static function versionGap(array $versions): array
    {
        $reason = self::REASON_NOT_CHECKED;
        foreach ($versions as $version) {
            $gap = (string) $version['gap'];
            if ($gap === VersionComparator::GAP_UNTRACKABLE) {
                $reason = self::REASON_UNTRACKABLE;
            }
            if (isset(HealthScore::LOSS[HealthScore::VERSION][$gap])) {
                $deployed = (string) $version['deployed_tag'];
                $latest = (string) $version['latest_tag'];

                return [$gap, $latest !== '' && $latest !== $deployed ? $deployed . ' → ' . $latest : $deployed, ''];
            }
        }

        return ['', '', $reason];
    }

    /**
     * @return array{string, string, string}
     */
    private static function tag(string $tag, string $digest): array
    {
        $level = self::tagLevel($tag, $digest);

        return $level === ''
            ? ['', '', self::REASON_NO_TAG]
            : [$level, $tag !== '' ? $tag : VersionLinker::shortDigest($digest), ''];
    }

    /**
     * Tag précis ou mobile (HealthScore::LEVEL_*) ; chaîne vide : ni tag ni empreinte connus.
     */
    public static function tagLevel(string $tag, string $digest): string
    {
        return match (true) {
            // Image désignée par sa seule empreinte : version figée, comme un numéro de version.
            $tag === ''                          => $digest !== '' ? HealthScore::LEVEL_VERSIONED : '',
            strtolower($tag) === 'latest'        => HealthScore::LEVEL_LATEST,
            VersionComparator::isTrackable($tag) => HealthScore::LEVEL_VERSIONED,
            default                              => HealthScore::LEVEL_UNVERSIONED,
        };
    }

    /**
     * Couleur et icône de chaque note ; la lettre est toujours écrite.
     *
     * @return array<string, array{color: string, icon: string}>
     */
    public static function gradeInfos(): array
    {
        return [
            'A' => ['color' => 'success', 'icon' => 'ti ti-shield-check'],
            'B' => ['color' => 'info', 'icon' => 'ti ti-circle-check'],
            'C' => ['color' => 'warning', 'icon' => 'ti ti-alert-circle'],
            'D' => ['color' => 'orange', 'icon' => 'ti ti-alert-triangle'],
            'E' => ['color' => 'danger', 'icon' => 'ti ti-alert-octagon'],
            'F' => ['color' => 'danger', 'icon' => 'ti ti-flame'],
            HealthScore::NOT_EVALUATED => ['color' => 'secondary', 'icon' => 'ti ti-help-circle'],
        ];
    }

    /**
     * Critères : libellé, icône, conseil quand il fait perdre des points, conseil quand la donnée manque.
     *
     * @return array<string, array{label: string, icon: string, fix: string, missing: string}>
     */
    public static function criterionInfos(): array
    {
        return [
            HealthScore::VULNERABILITIES => [
                'label'   => __('Vulnérabilités', 'dockerinventory'),
                'icon'    => 'ti ti-bug',
                'fix'     => __('Mettre à jour l’image vers une version corrigée.', 'dockerinventory'),
                'missing' => __(
                    'Importer une analyse récente de l’image (Trivy, Grype...) ou la lire dans Harbor.',
                    'dockerinventory'
                ),
            ],
            HealthScore::EOL => [
                'label'   => __('Fin de support', 'dockerinventory'),
                'icon'    => 'ti ti-calendar-x',
                'fix'     => __('Prévoir le passage à une branche encore maintenue.', 'dockerinventory'),
                'missing' => __(
                    'Demander à l’administrateur de vérifier les réglages de fin de support du plugin.',
                    'dockerinventory'
                ),
            ],
            HealthScore::VERSION => [
                'label'   => __('Écart de version', 'dockerinventory'),
                'icon'    => ImageVersion::getIcon(),
                'fix'     => __('Prévoir la mise à jour vers la dernière version publiée.', 'dockerinventory'),
                'missing' => __(
                    'Lire What’s Up Docker ou vérifier les registres (bloc « Sources » de la liste des services).',
                    'dockerinventory'
                ),
            ],
            HealthScore::REGISTRY => [
                'label'   => __('Registre', 'dockerinventory'),
                'icon'    => 'ti ti-building-warehouse',
                'fix'     => __('Copier l’image dans un registre maîtrisé et la déployer de là.', 'dockerinventory'),
                'missing' => __(
                    'Demander à l’administrateur de déclarer les registres maîtrisés.',
                    'dockerinventory'
                ),
            ],
            HealthScore::TAG => [
                'label'   => __('Tag de l’image', 'dockerinventory'),
                'icon'    => 'ti ti-tag',
                'fix'     => __('Déployer un numéro de version précis plutôt qu’un tag mobile.', 'dockerinventory'),
                'missing' => __('Relancer la lecture de la source du service.', 'dockerinventory'),
            ],
            HealthScore::RUNTIME => [
                'label'   => RuntimeAlert::getTypeName(2),
                'icon'    => RuntimeAlert::getIcon(),
                'fix'     => __('Examiner les alertes de l’onglet « Alertes d’exécution ».', 'dockerinventory'),
                'missing' => __('Vérifier que Falco surveille l’hôte de ce service.', 'dockerinventory'),
            ],
        ];
    }

    /**
     * Libellé de chaque niveau, repris des écrans qui montrent déjà ces données.
     */
    public static function levelLabel(string $criterion, string $level): string
    {
        if ($criterion === HealthScore::VULNERABILITIES && $level === HealthScore::LEVEL_KEV) {
            return __('Vulnérabilité exploitée activement (CISA KEV)', 'dockerinventory');
        }

        return match ($criterion) {
            HealthScore::VULNERABILITIES => HarborArtifact::severityInfo($level)['label'],
            HealthScore::EOL             => LifecycleProduct::statusInfo($level)['label'],
            HealthScore::VERSION         => ImageVersion::gapInfo($level)['label'],
            HealthScore::REGISTRY        => HarborArtifact::provenanceInfos()[$level]['label'] ?? $level,
            HealthScore::RUNTIME         => RuntimeAlert::priorityInfos()[FalcoMapper::rank($level) ?? -1]['label']
                ?? $level,
            default                      => [
                HealthScore::LEVEL_LATEST      => __('Tag « latest »', 'dockerinventory'),
                HealthScore::LEVEL_UNVERSIONED => __('Tag sans numéro de version', 'dockerinventory'),
                HealthScore::LEVEL_VERSIONED   => __('Version précise', 'dockerinventory'),
            ][$level] ?? $level,
        };
    }

    /**
     * Pourquoi la donnée d'un critère manque.
     */
    private static function reasonLabel(string $reason): string
    {
        return [
            self::REASON_NO_IMAGE    => __('Image du service inconnue.', 'dockerinventory'),
            self::REASON_NO_SCAN     => __('Aucune analyse réussie pour cette image.', 'dockerinventory'),
            self::REASON_STALE_SCAN  => sprintf(
                __('Analyse de plus de %d jours sans faille grave : trop ancienne pour compter.', 'dockerinventory'),
                ImageScan::STALE_DAYS
            ),
            self::REASON_NOT_CHECKED => ImageVersion::gapInfo(VersionComparator::GAP_UNKNOWN)['help'],
            self::REASON_UNTRACKABLE => ImageVersion::gapInfo(VersionComparator::GAP_UNTRACKABLE)['help'],
            self::REASON_NO_MANAGED_REGISTRY =>
                HarborArtifact::provenanceInfos()[HarborLinker::PROVENANCE_UNKNOWN]['help'],
            self::REASON_NO_TAG      => __('Tag non transmis par la source.', 'dockerinventory'),
            self::REASON_NO_ALERT    => sprintf(
                __('Aucune alerte depuis %d jours, ou service non surveillé.', 'dockerinventory'),
                RuntimeAlert::RECENT_DAYS
            ),
        ][$reason] ?? LifecycleProduct::reasonLabels()[$reason] ?? '';
    }

    /**
     * Score prêt à afficher : note, critères du plus coûteux au moins coûteux, explications.
     *
     * @param ServiceResult $result
     * @return array<string, mixed>
     */
    public static function present(array $result): array
    {
        $infos = self::criterionInfos();
        $criteria = [];
        foreach ($result['criteria'] as $code => $row) {
            $missing = $row['state'] === HealthScore::STATE_MISSING;
            $reason = $result['reasons'][$code];
            $criteria[] = $row + [
                'code'    => $code,
                'label'   => $infos[$code]['label'],
                'icon'    => $infos[$code]['icon'],
                'finding' => $missing || $row['level'] === ''
                    ? self::reasonLabel($reason) : self::levelLabel($code, $row['level']),
                'value'   => $result['values'][$code] ?? '',
                'lost'    => \Html::formatNumber($row['points'], false, fmod($row['points'], 1.0) === 0.0 ? 0 : 1),
                'advice'  => match (true) {
                    $row['state'] === HealthScore::STATE_LOSS      => $infos[$code]['fix'],
                    $missing && $reason !== self::REASON_NO_IMAGE => $infos[$code]['missing'],
                    default                                        => '',
                },
            ];
        }
        usort($criteria, static fn (array $a, array $b): int => $b['points'] <=> $a['points']);

        return self::badge($result['grade'], $result['score']) + [
            'coverage'     => $result['coverage'],
            'capped'       => $result['capped'],
            'min_coverage' => ScoreSettings::get()['min_coverage'],
            'criteria'     => $criteria,
            // Critères qui coûtent des points, du plus au moins coûteux (listes).
            'losses'       => array_column(array_filter(
                $criteria,
                static fn (array $row): bool => $row['state'] === HealthScore::STATE_LOSS
            ), 'label'),
        ];
    }

    /**
     * @return array{grade: string, score: int|null, color: string, icon: string}
     */
    public static function badge(string $grade, ?int $score): array
    {
        return ['grade' => $grade, 'score' => $score] + self::gradeInfos()[$grade];
    }

    /**
     * Note d'une application et de ses services, prêtes à afficher. Seuls les services actifs que la
     * personne connectée peut lire comptent.
     *
     * @param array<int, array<string, mixed>> $rows Services de l'application, par identifiant.
     * @return array{appliance: array<string, mixed>|null, services: array<int, array<string, mixed>>}
     */
    public static function forAppliance(array $rows): array
    {
        $results = self::forServices($rows);
        if ($results === []) {
            return ['appliance' => null, 'services' => []];
        }
        $appliance = HealthScore::appliance($results);
        $worst = $appliance['worst'];

        return [
            'appliance' => self::badge($appliance['grade'], $appliance['score']) + [
                'capped'    => $appliance['capped'],
                'evaluated' => $appliance['evaluated'],
                'total'     => $appliance['total'],
                'worst'     => $appliance['grade'] !== HealthScore::NOT_EVALUATED ? [
                    'name' => $results[$worst]['name'],
                    'url'  => Service::getFormURLWithID($worst),
                ] : null,
            ],
            'services'  => array_map(self::present(...), $results),
        ];
    }

    /**
     * Résumé au-dessus de la liste des services : nombre de services par note, et les moins bien notés.
     *
     * @return array{total: int, grades: list<array<string, mixed>>, worst: list<array<string, mixed>>}
     */
    public static function overview(): array
    {
        $all = self::all();
        $counts = array_count_values(array_column($all, 'grade'));
        $grades = [];
        foreach ([...HealthScore::GRADES, HealthScore::NOT_EVALUATED] as $grade) {
            $grades[] = self::badge($grade, null) + ['count' => $counts[$grade] ?? 0];
        }
        $worst = array_filter(
            $all,
            static fn (array $result): bool => HealthScore::rank($result['grade']) < HealthScore::rank('B')
        );
        uasort($worst, HealthScore::compare(...));
        $rows = [];
        foreach (array_slice($worst, 0, self::WORST_LIMIT, true) as $id => $result) {
            $rows[] = [
                'name'       => $result['name'],
                'stack_name' => $result['stack_name'],
                'url'        => Service::getFormURLWithID($id),
                'score'      => self::present($result),
            ];
        }

        return ['total' => count($all), 'grades' => $grades, 'worst' => $rows];
    }

    /**
     * Onglet « Score » de la configuration : réglages, valeurs par défaut, points perdus par constat.
     *
     * @param array<mixed> $draft Saisie refusée à rendre (FormDraft), vide sinon.
     * @return array<string, mixed>
     */
    public static function settingsView(array $draft = []): array
    {
        $settings = ScoreSettings::get();
        $defaults = ScoreSettings::defaults();
        $weights = is_array($draft['weights'] ?? null) ? $draft['weights'] : [];
        $minimums = is_array($draft['thresholds'] ?? null) ? $draft['thresholds'] : [];
        $criteria = [];
        foreach (self::criterionInfos() as $code => $info) {
            $levels = [];
            foreach (HealthScore::LOSS[$code] as $level => $loss) {
                $levels[] = ['label' => self::levelLabel($code, $level), 'loss' => $loss];
            }
            $criteria[] = $info + [
                'code'    => $code,
                'weight'  => FormDraft::text($weights, $code, (string) $settings['weights'][$code]),
                'default' => $defaults['weights'][$code],
                'levels'  => $levels,
            ];
        }
        $thresholds = [];
        foreach ($settings['thresholds'] as $grade => $minimum) {
            $thresholds[] = self::badge($grade, null) + [
                'minimum' => FormDraft::text($minimums, $grade, (string) $minimum),
                'default' => $defaults['thresholds'][$grade],
            ];
        }

        return [
            'criteria'             => $criteria,
            'thresholds'           => $thresholds,
            'min_coverage'         => FormDraft::text(
                $draft,
                'min_coverage',
                (string) $settings['min_coverage']
            ),
            'default_min_coverage' => $defaults['min_coverage'],
            'max'                  => ScoreSettings::MAX_WEIGHT,
            'stale_days'           => ImageScan::STALE_DAYS,
        ];
    }
}

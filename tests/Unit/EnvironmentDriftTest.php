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

use GlpiPlugin\Dockerinventory\Drift\EnvironmentComparator;
use GlpiPlugin\Dockerinventory\Drift\EnvironmentRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Environnement d'un service et comparaison des versions entre environnements (#87).
 */
final class EnvironmentDriftTest extends TestCase
{
    public function testRulesAreParsedOrRefused(): void
    {
        $this->assertSame([], EnvironmentRules::parseRules(" \n"));
        $rules = EnvironmentRules::parseRules("*-prod = Production\r\n\n recette-* =Recette (interne)");
        $this->assertNotNull($rules);
        $this->assertSame("*-prod = Production\nrecette-* = Recette (interne)", EnvironmentRules::rulesText($rules));
        $long = str_repeat("a = b\n", 101);
        foreach (['sans signe', '* = Production', 'x =', '= Production', 'x = <b>', $long] as $wrong) {
            $this->assertNull(EnvironmentRules::parseRules($wrong), $wrong);
        }
    }

    public function testLabels(): void
    {
        $this->assertSame(['env', 'a.b/c-d'], EnvironmentRules::parseLabels("env\nenv\na.b/c-d\n<x>\nun deux"));
        $names = ['environment', 'env'];
        $labels = ['env' => ' recette ', 'x' => 'secret'];
        $this->assertSame('recette', EnvironmentRules::fromLabels($names, $labels, []));
        $this->assertSame('prod', EnvironmentRules::fromLabels($names, ['env' => 'x'], ['environment' => 'prod']));
        $this->assertSame('', EnvironmentRules::fromLabels($names, ['env' => '<script>'], ['env' => ['x']], []));
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string, string}>
     */
    public static function services(): iterable
    {
        yield 'étiquette' => [['label' => 'recette', 'stack' => 'app-recette'], 'recette', 'label', 'app'];
        yield 'étiquette renommée' => [['label' => 'prod', 'stack' => 'prod_app'], 'Production', 'label', 'app'];
        yield 'règle sur la stack' => [['stack' => 'app-PROD'], 'Production', 'rule', 'app'];
        yield 'règle sur Portainer' => [['stack' => 'app', 'endpoint' => 'docker-recette'], 'Recette', 'rule', 'app'];
        yield 'règle sur la connexion' => [['stack' => 'app', 'connection' => 'x-prod'], 'Production', 'rule', 'app'];
        yield 'application' => [['stack' => 'app-test', 'appliance' => 'Test'], 'Test', 'appliance', 'app'];
        yield 'nom égal à l’environnement' => [['stack' => 'test', 'appliance' => 'Test'], 'Test', 'appliance', 'test'];
        yield 'inconnu, jamais deviné' => [['stack' => 'app-preprod'], '', '', 'app-preprod'];
    }

    /**
     * @param array<string, string> $service
     */
    #[DataProvider('services')]
    public function testResolve(array $service, string $name, string $source, string $base): void
    {
        $rules = EnvironmentRules::parseRules("prod = Production\n*-prod = Production\n*-recette = Recette");
        $this->assertNotNull($rules);
        $service += ['label' => '', 'stack' => '', 'endpoint' => '', 'connection' => '', 'appliance' => ''];
        $resolved = EnvironmentRules::resolve($rules, $service);
        $this->assertSame([$name, $source], [$resolved['name'], $resolved['source']]);
        $this->assertSame($base, EnvironmentRules::baseName($service['stack'], $resolved));
    }

    /**
     * @return array<string, mixed>
     */
    private static function deployment(
        string $environment,
        string $tag,
        string $digest = '',
        string $image = 'a'
    ): array {
        return [
            'id' => 1, 'entity' => 0, 'application' => 'app', 'service' => 'web', 'environment' => $environment,
            'image' => $image, 'tag' => $tag, 'digest' => $digest,
        ];
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, string}>
     */
    public static function pairs(): iterable
    {
        $d = self::deployment(...);
        yield 'même version' => [$d('P', '1.2.0'), $d('R', 'v1.2.0', '', 'r.test/x/a'), 'ok'];
        yield 'versions différentes' => [$d('P', '1.2.0'), $d('R', '1.3.0'), 'drift'];
        yield 'images différentes' => [$d('P', '1.2.0'), $d('R', '1.2.0', '', 'b'), 'drift'];
        yield 'latest sans empreinte' => [$d('P', 'latest', 'x'), $d('R', 'latest'), 'unverified'];
        yield 'latest, même empreinte' => [$d('P', 'latest', 'x'), $d('R', 'latest', 'x'), 'ok'];
        yield 'latest, autre empreinte' => [$d('P', 'latest', 'x'), $d('R', 'latest', 'y'), 'drift'];
        yield 'image inconnue' => [$d('P', '1.2.0'), $d('R', '', '', ''), 'unverified'];
    }

    /**
     * @param array<string, mixed> $a
     * @param array<string, mixed> $b
     */
    #[DataProvider('pairs')]
    public function testGroupStatus(array $a, array $b, string $status): void
    {
        $groups = EnvironmentComparator::groups([$a, $b]);
        $this->assertCount(1, $groups);
        $this->assertSame($status, $groups[0]['status']);
        $this->assertSame(['P', 'R'], array_keys($groups[0]['environments']));
    }

    public function testOnlySameApplicationInTwoEnvironmentsIsCompared(): void
    {
        $production = self::deployment('Production', '1');
        $this->assertSame([], EnvironmentComparator::groups([]));
        $this->assertSame([], EnvironmentComparator::groups([$production, self::deployment('production', '2')]));
        foreach (['entity' => 5, 'application' => 'autre', 'service' => 'api'] as $field => $value) {
            $other = [$field => $value] + self::deployment('Recette', '2');
            $this->assertSame([], EnvironmentComparator::groups([$production, $other]), $field);
        }
        // Versions différentes avant versions identiques.
        $same = ['application' => 'aaa'];
        $groups = EnvironmentComparator::groups([
            $same + self::deployment('Production', '1'), $same + self::deployment('Recette', '1'),
            $production, self::deployment('Recette', '2'),
        ]);
        $this->assertSame(['drift', 'ok'], array_column($groups, 'status'));
    }
}

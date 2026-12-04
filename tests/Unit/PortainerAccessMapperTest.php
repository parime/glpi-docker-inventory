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

use GlpiPlugin\Dockerinventory\Kubernetes\RbacMapper;
use GlpiPlugin\Dockerinventory\Portainer\PortainerAccessMapper as Mapper;
use GlpiPlugin\Dockerinventory\Tests\PortainerFixture;
use PHPUnit\Framework\TestCase;

/**
 * Revue des accès Portainer (#81) sur le jeu de données du faux Portainer : réponses aux formes de
 * l'API Portainer CE 2.45 (utilisateurs, équipes, appartenances, groupes, environnements, jetons).
 */
final class PortainerAccessMapperTest extends TestCase
{
    /** 2026-06-01 12:00:00 UTC. */
    private const NOW = 1780315200;

    /**
     * @param array<string, mixed> $changes Clés de « access » remplacées.
     * @return array<string, array<string, mixed>> Revue par identifiant Portainer.
     */
    private static function review(array $changes = [], ?int $authMethod = null): array
    {
        $fixture = PortainerFixture::load();
        $access = array_replace($fixture['access'], $changes);
        $tokens = [];
        foreach ($access['tokens'] as $id => $list) {
            $tokens[(int) $id] = $list;
        }
        $reviews = Mapper::evaluate(
            $access['users'],
            $access['teams'],
            $access['team_memberships'],
            $access['endpoint_groups'],
            $fixture['endpoints'],
            $tokens,
            $authMethod ?? Mapper::authMethod($access['settings_public']),
            self::NOW
        );
        $byName = [];
        foreach ($reviews as $review) {
            $byName[$review['username']] = $review;
        }

        return $byName;
    }

    public function testAdministratorsAndInitialLocalAccount(): void
    {
        $review = self::review();
        $this->assertCount(6, $review);
        // Annuaire LDAP : l'administrateur initial (Id 1) reste un compte local de secours.
        $this->assertSame([Mapper::ADMIN, Mapper::LOCAL_FALLBACK], $review['admin']['findings']);
        $this->assertTrue($review['admin']['is_initial_admin']);
        $this->assertTrue($review['admin']['is_local']);
        $this->assertSame(RbacMapper::SEVERITY_HIGH, $review['admin']['severity']);
        // Un administrateur voit tous les environnements, sans origine à détailler.
        $this->assertSame(3, $review['admin']['environments_count']);
        $this->assertSame([], $review['admin']['environments'][0]['via']);
        // Jetons d'un autre administrateur : non lus.
        $this->assertSame(Mapper::TOKENS_UNKNOWN, $review['admin']['tokens']);
        $this->assertSame([Mapper::ADMIN], $review['jane.durand']['findings']);
        $this->assertFalse($review['jane.durand']['is_local']);
        $this->assertSame(0, $review['jane.durand']['tokens']);
    }

    public function testAccessThroughUserTeamAndGroupPolicies(): void
    {
        $review = self::review();
        // glpi-lecture : accès direct à un seul environnement, jeton utilisé récemment.
        $lecture = $review['glpi-lecture'];
        $this->assertSame(Mapper::ROLE_STANDARD, $lecture['role']);
        $this->assertSame(['swarm-production'], array_column($lecture['environments'], 'name'));
        $this->assertSame(
            [['kind' => Mapper::VIA_USER, 'team' => '', 'group' => '']],
            $lecture['environments'][0]['via']
        );
        $this->assertSame([], $lecture['findings']);
        $this->assertSame('', $lecture['severity']);
        $this->assertSame(1, $lecture['tokens']);
        $this->assertSame(0, $lecture['tokens_idle']);
        $this->assertSame(1780128000, $lecture['token_last_used']);

        // dev-equipe : équipe « developpeurs » sur le groupe « production » (deux environnements)
        // et accès direct au troisième : tous les environnements.
        $dev = $review['dev-equipe'];
        $this->assertSame(3, $dev['environments_count']);
        $this->assertSame(
            [['kind' => Mapper::VIA_TEAM, 'team' => 'developpeurs', 'group' => 'production']],
            $dev['environments'][0]['via']
        );
        $this->assertSame([['name' => 'developpeurs', 'leader' => false]], $dev['teams']);
        $this->assertSame([Mapper::ALL_ENVIRONMENTS], $dev['findings']);
        $this->assertSame(RbacMapper::SEVERITY_MEDIUM, $dev['severity']);
    }

    public function testAccountsWithoutAccessAndIdleTokens(): void
    {
        $review = self::review();
        // stagiaire : aucun environnement, jeton créé il y a plus de 90 jours et jamais utilisé.
        $this->assertSame([Mapper::IDLE_TOKEN, Mapper::NO_ACCESS], $review['stagiaire']['findings']);
        $this->assertSame(1, $review['stagiaire']['tokens_idle']);
        $this->assertSame(0, $review['stagiaire']['token_last_used']);
        // chef-ops : chef d'équipe sans environnement, pas « sans accès » (il gère son équipe).
        $this->assertSame([], $review['chef-ops']['findings']);
        $this->assertSame([['name' => 'ops', 'leader' => true]], $review['chef-ops']['teams']);
    }

    public function testRecentUnusedTokenIsNotIdle(): void
    {
        $tokens = PortainerFixture::load()['access']['tokens'];
        $tokens['5'][0]['dateCreated'] = self::NOW - 10 * 86400;
        $this->assertSame(0, self::review(['tokens' => $tokens])['stagiaire']['tokens_idle']);
    }

    public function testInternalAuthenticationMakesEveryAccountLocal(): void
    {
        $review = self::review([], Mapper::AUTH_INTERNAL);
        foreach ($review as $user) {
            $this->assertTrue($user['is_local'], $user['username']);
            $this->assertContains(Mapper::LOCAL_ACCOUNT, $user['findings'], $user['username']);
            $this->assertNotContains(Mapper::LOCAL_FALLBACK, $user['findings'], $user['username']);
        }
        $this->assertSame(RbacMapper::SEVERITY_LOW, $review['chef-ops']['severity']);
    }

    public function testAuthMethodAndSeverities(): void
    {
        $this->assertSame(Mapper::AUTH_LDAP, Mapper::authMethod(['AuthenticationMethod' => 2]));
        $this->assertSame(Mapper::AUTH_OAUTH, Mapper::authMethod(['AuthenticationMethod' => 3]));
        $this->assertSame(Mapper::AUTH_INTERNAL, Mapper::authMethod(['AuthenticationMethod' => 9]));
        $this->assertSame(Mapper::AUTH_INTERNAL, Mapper::authMethod([]));
        $this->assertSame(RbacMapper::SEVERITY_CRITICAL, Mapper::worst([Mapper::ADMIN, Mapper::GLPI_DISABLED]));
        $this->assertSame('', Mapper::worst([]));
        $this->assertSame(
            [Mapper::GLPI_DISABLED, Mapper::ADMIN, Mapper::NO_GLPI_USER],
            Mapper::sorted([Mapper::NO_GLPI_USER, Mapper::ADMIN, Mapper::GLPI_DISABLED, Mapper::ADMIN])
        );
    }

    public function testMissingListsAndOddValuesAreTolerated(): void
    {
        $reviews = Mapper::evaluate(
            [['Id' => 0, 'Username' => 'ignoré'], ['Id' => 7, 'Username' => ['x'], 'Role' => 2]],
            [],
            [['UserID' => 7, 'TeamID' => 99, 'Role' => 2]],
            [],
            [['Id' => 1, 'Name' => 'seul', 'GroupId' => 5, 'TeamAccessPolicies' => ['99' => ['RoleId' => 0]]]],
            [7 => null],
            Mapper::AUTH_LDAP,
            self::NOW
        );
        $this->assertCount(1, $reviews);
        $this->assertSame('', $reviews[0]['username']);
        $this->assertSame([['name' => '#99', 'leader' => false]], $reviews[0]['teams']);
        $this->assertSame('#99', $reviews[0]['environments'][0]['via'][0]['team']);
        $this->assertSame(Mapper::TOKENS_UNKNOWN, $reviews[0]['tokens']);
        // Un seul environnement : « tous les environnements » n'a pas de sens.
        $this->assertSame([], $reviews[0]['findings']);
    }
}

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

use GlpiPlugin\Dockerinventory\Hardening\EnvironmentSecrets as E;
use GlpiPlugin\Dockerinventory\Hardening\HardeningMapper as M;
use GlpiPlugin\Dockerinventory\Ticket\EnvTicketPolicy;
use GlpiPlugin\Dockerinventory\Ticket\TicketPolicy;
use GlpiPlugin\Dockerinventory\Ticket\VulnTicketPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Secrets en clair dans les variables d'environnement (#200) : noms et formes reconnus, bonnes
 * pratiques sans alerte, valeur jamais rendue. Les valeurs sont fictives ; celles qui ont la forme
 * d'une clé sont assemblées ici pour ne pas ressembler à un vrai secret dans le dépôt.
 */
final class EnvironmentSecretsTest extends TestCase
{
    private const VALUE = 'Zebre-Fictif-4821';

    /**
     * @return iterable<string, array{string}>
     */
    public static function secretNames(): iterable
    {
        $names = [
            'DB_PASSWORD', 'MYSQL_ROOT_PASSWORD', 'PGPASSWORD', 'REDIS_PASS', 'SMTP_PWD', 'PASSWORD1',
            'API_KEY', 'APIKEY', 'apiKey', 'OPENAI_API_KEY', 'AWS_SECRET_ACCESS_KEY', 'SECRET_KEY_BASE',
            'JWT_SECRET', 'GITHUB_TOKEN', 'spring.datasource.password', 'ConnectionStrings__DbPassword',
            'KEY_PASSPHRASE', 'MOT_DE_PASSE_BASE', 'BASE_MDP', 'REGISTRY_CREDENTIALS',
        ];
        foreach ($names as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('secretNames')]
    public function testEvocativeNameWithLiteralValueIsReported(string $name): void
    {
        $this->assertSame(E::REASON_NAME, E::reason($name, self::VALUE));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function harmlessVariables(): iterable
    {
        $names = [
            'TOKEN_TTL', 'PASSWORD_MIN_LENGTH', 'PASSWORD_POLICY', 'MAX_TOKEN', 'SECRET_NAME', 'API_KEY_HEADER',
            'PASSWORD_RESET_TIMEOUT', 'TOKEN_ENDPOINT', 'AWS_ACCESS_KEY_ID', 'JWT_PUBLIC_KEY', 'DB_PASSWORD_FILE',
            'POSTGRES_PASSWORD_FILE', 'PWD', 'OLDPWD', 'GPG_KEY', 'KEYCLOAK_REALM', 'BYPASS_CACHE', 'COMPASS',
            'PATH', 'DB_USER', 'TOKENIZERS_PARALLELISM',
        ];
        foreach ($names as $name) {
            yield $name => [$name, self::VALUE];
        }
        $values = [
            '', '  ', '""', 'true', 'False', 'yes', 'off', '0', '1', 'null', 'none', '${DB_PASSWORD}', '$DB_PASSWORD',
            '$(DB_PASSWORD)', '{{ vault_password }}', '*****',
            'vault:secret/data/base#password', 'op://coffre/base/pass',
            'arn:aws:secretsmanager:eu-west-3:000000000000:secret:base', '/run/secrets/db_password',
            '/var/run/secrets/db', 'https://auth.exemple.test/token',
        ];
        foreach ($values as $value) {
            yield 'DB_PASSWORD=' . $value => ['DB_PASSWORD', $value];
        }
        yield 'adresse sans mot de passe' => ['DATABASE_URL', 'postgres://base.exemple.test:5432/app'];
        yield 'adresse avec compte seul' => ['DATABASE_URL', 'postgres://app@base.exemple.test/app'];
        yield 'mot de passe par référence' => ['DATABASE_URL', 'postgres://app:${DB_PASSWORD}@base.exemple.test/app'];
        yield 'chaîne par référence' => ['DSN', 'Server=base;Password=$(DB_PASSWORD);'];
    }

    #[DataProvider('harmlessVariables')]
    public function testGoodPracticeAndSettingsAreNotReported(string $name, string $value): void
    {
        $this->assertSame('', E::reason($name, $value));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function knownFormats(): iterable
    {
        $filler = str_repeat('Ab3', 14);
        yield 'clé privée' => ['-----BEGIN RSA ' . "PRIVATE KEY-----\n" . $filler, E::REASON_KEY];
        yield 'AWS' => ['AK' . 'IA' . str_repeat('Z', 16), E::REASON_KEY];
        yield 'GitHub' => ['gh' . 'p_' . substr($filler, 0, 36), E::REASON_KEY];
        yield 'GitLab' => ['gl' . 'pat-' . substr($filler, 0, 20), E::REASON_KEY];
        yield 'Slack' => ['xo' . 'xb-' . substr($filler, 0, 20), E::REASON_KEY];
        yield 'Google' => ['AI' . 'za' . substr($filler, 0, 35), E::REASON_KEY];
        yield 'Stripe' => ['sk' . '_live_' . substr($filler, 0, 24), E::REASON_KEY];
        yield 'JWT' => ['ey' . 'J' . $filler . '.ey' . 'J' . $filler . '.' . $filler, E::REASON_KEY];
        yield 'adresse' => ['postgres://app:' . self::VALUE . '@base.exemple.test/app', E::REASON_CONNECTION];
        yield 'JDBC' => ['jdbc:mysql://base/app?user=app&password=' . self::VALUE, E::REASON_CONNECTION];
        yield 'chaîne' => ['Server=base;User Id=app;Password=' . self::VALUE . ';', E::REASON_CONNECTION];
        yield 'option Java' => ['-Xmx1g -Dspring.datasource.password=' . self::VALUE, E::REASON_CONNECTION];
    }

    #[DataProvider('knownFormats')]
    public function testKnownFormatIsReportedWhateverTheName(string $value, string $reason): void
    {
        $this->assertSame($reason, E::reason('REGLAGE', $value));
        $this->assertSame($reason, E::reason('REGLAGE_FILE', $value));
    }

    public function testDefaultValueWrittenInAReferenceIsStillPlainText(): void
    {
        $this->assertSame(E::REASON_NAME, E::reason('DB_PASSWORD', '${AUTRE:-' . self::VALUE . '}'));
    }

    public function testDockerListKeepsNamesAndReasonsOnly(): void
    {
        $variables = E::fromDocker([
            'PATH=/usr/bin', 'DB_PASSWORD=' . self::VALUE . '=suite', 'API_KEY=', 'ADMIN_PASSWORD_FILE=/run/secrets/a',
            'PASSWORD ' . self::VALUE, 42, null, ['PASSWORD=' . self::VALUE],
        ]);
        $this->assertSame([['name' => 'DB_PASSWORD', 'reason' => E::REASON_NAME]], $variables);
    }

    public function testKubernetesReferencesAreGoodPractice(): void
    {
        $variables = E::fromKubernetes([
            ['name' => 'DB_PASSWORD', 'valueFrom' => ['secretKeyRef' => ['name' => 'base', 'key' => 'mdp']]],
            ['name' => 'API_TOKEN', 'valueFrom' => ['configMapKeyRef' => ['name' => 'app', 'key' => 'jeton']]],
            ['name' => 'SMTP_PASSWORD', 'value' => self::VALUE],
            ['name' => 'EMPTY_PASSWORD'],
            ['value' => self::VALUE],
            'PASSWORD=' . self::VALUE,
        ]);
        $this->assertSame([['name' => 'SMTP_PASSWORD', 'reason' => E::REASON_NAME]], $variables);
    }

    public function testUntrustedNameIsCleanedAndNeverHoldsASecret(): void
    {
        $key = 'gh' . 'p_' . str_repeat('Ab3', 12);
        $variables = E::fromDocker([
            '<script>alert(1)</script>_PASSWORD=' . self::VALUE,
            $key . '_TOKEN=' . self::VALUE,
            'X' . str_repeat('A', 300) . '_PASSWORD=' . self::VALUE,
        ]);
        $names = array_column($variables, 'name');
        $this->assertCount(3, $names);
        $this->assertContains('?script?alert?1???script?_PASSWORD', $names);
        $this->assertContains(E::HIDDEN_NAME, $names);
        foreach ($names as $name) {
            $this->assertLessThanOrEqual(E::NAME_MAX, strlen($name));
            $this->assertStringNotContainsString($key, $name);
        }
    }

    public function testNumberOfVariablesIsBounded(): void
    {
        $env = array_map(static fn (int $i): string => 'S' . $i . '_PASSWORD=' . self::VALUE, range(1, 200));
        $this->assertCount(E::MAX_VARIABLES, E::fromDocker($env));
    }

    /**
     * Les paramètres qui portent une valeur sont masqués des traces d'appel de PHP.
     */
    public function testParametersHoldingAValueAreHiddenFromStackTraces(): void
    {
        $checked = 0;
        foreach ((new \ReflectionClass(E::class))->getMethods() as $method) {
            foreach ($method->getParameters() as $parameter) {
                if (in_array($parameter->getName(), ['value', 'env'], true)) {
                    $this->assertNotSame([], $parameter->getAttributes(\SensitiveParameter::class), $method->getName());
                    $checked++;
                }
            }
        }
        $this->assertGreaterThanOrEqual(6, $checked);
    }

    /**
     * Les trois sources, option activée puis désactivée : un écart haut avec les noms, puis rien.
     */
    public function testFindingOfEachSourceOnlyWhenRequested(): void
    {
        $env = ['DB_PASSWORD=' . self::VALUE, 'MODE=production'];
        $k8s = ['name' => 'app', 'env' => [['name' => 'DB_PASSWORD', 'value' => self::VALUE]]];
        $sources = [
            'conteneur'  => static fn (bool $on): array => M::fromContainerInspect(['Config' => ['Env' => $env]], $on),
            'Swarm'      => static fn (bool $on): array => M::fromSwarmService(
                ['Spec' => ['TaskTemplate' => ['ContainerSpec' => ['Env' => $env]]]],
                [],
                $on
            ),
            'Kubernetes' => static fn (bool $on): array => M::fromPodSpec([], $k8s, $on),
        ];
        foreach ($sources as $source => $read) {
            $this->assertNotContains(M::PLAINTEXT_SECRET, array_column($read(false), 'code'), $source);
            $found = array_column($read(true), null, 'code')[M::PLAINTEXT_SECRET] ?? null;
            $this->assertSame([
                'code'      => M::PLAINTEXT_SECRET,
                'detail'    => 'DB_PASSWORD',
                'variables' => [['name' => 'DB_PASSWORD', 'reason' => E::REASON_NAME]],
            ], $found, $source);
            $this->assertStringNotContainsString(self::VALUE, M::encode($read(true)), $source);
        }
        $this->assertSame(M::SEVERITY_HIGH, M::severity(M::PLAINTEXT_SECRET));
    }

    public function testFindingIsMergedStoredAndRemoved(): void
    {
        $first = M::fromContainerInspect(['Config' => ['Env' => ['A_PASSWORD=' . self::VALUE]]], true);
        $second = M::fromContainerInspect(
            ['Config' => ['Env' => ['B_TOKEN=' . self::VALUE, 'A_PASSWORD=' . self::VALUE]]],
            true
        );
        $merged = M::merge([$first, $second]);
        $finding = array_column($merged, null, 'code')[M::PLAINTEXT_SECRET];
        $this->assertSame(['A_PASSWORD', 'B_TOKEN'], array_column($finding['variables'] ?? [], 'name'));
        $this->assertSame($merged, M::decode(M::encode($merged)));
        $kept = M::withoutSecrets($merged);
        $this->assertCount(count($merged) - 1, $kept);
        $this->assertNotContains(M::PLAINTEXT_SECRET, array_column($kept, 'code'));

        // Base modifiée à la main : raison inconnue ou liste absente, l'écart est ignoré.
        $this->assertSame([], M::decode('[{"code":"plaintext_secret","detail":"X"}]'));
        $this->assertSame([], M::decode(
            '[{"code":"plaintext_secret","variables":[{"name":"X","reason":"autre"},{"name":["X"],"reason":"name"}]}]'
        ));
    }

    public function testTicketDecisions(): void
    {
        $high = VulnTicketPolicy::THRESHOLD_HIGH;
        $findings = M::secretFindings([
            ['name' => 'A_PASSWORD', 'reason' => E::REASON_NAME],
            ['name' => 'B_TOKEN', 'reason' => E::REASON_NAME],
        ]);
        $situation = EnvTicketPolicy::situation($findings, false);
        $this->assertSame(['known' => true, 'names' => ['A_PASSWORD', 'B_TOKEN']], $situation);
        $none = EnvTicketPolicy::situation([], false);

        $cases = [
            // Seuil « haute » : ticket ; seuil « critique » : rien (l'écart est haut).
            [TicketPolicy::ACTION_CREATE, $situation, null, false, $high],
            [TicketPolicy::ACTION_NONE, $situation, null, false, VulnTicketPolicy::THRESHOLD_CRITICAL],
            [TicketPolicy::ACTION_NONE, $none, null, false, $high],
            // Ticket ouvert : suivi seulement si la liste change, jamais un second ticket.
            [TicketPolicy::ACTION_NONE, $situation, ['B_TOKEN', 'A_PASSWORD'], true, $high],
            [TicketPolicy::ACTION_FOLLOWUP, $situation, ['A_PASSWORD'], true, $high],
            [TicketPolicy::ACTION_FOLLOWUP, $none, ['A_PASSWORD'], true, $high],
            // Ticket fermé : un autre seulement pour une variable jamais signalée.
            [TicketPolicy::ACTION_NONE, $situation, ['A_PASSWORD', 'B_TOKEN', 'C'], false, $high],
            [TicketPolicy::ACTION_CREATE, $situation, ['A_PASSWORD'], false, $high],
            // Jamais analysé, ou exception en cours : rien.
            [TicketPolicy::ACTION_NONE, EnvTicketPolicy::situation(null, false), ['A_PASSWORD'], true, $high],
            [TicketPolicy::ACTION_NONE, EnvTicketPolicy::situation($findings, true), ['A_PASSWORD'], true, $high],
        ];
        foreach ($cases as $i => [$expected, $state, $tracked, $open, $threshold]) {
            $this->assertSame($expected, EnvTicketPolicy::decide($state, $tracked, $open, $threshold), 'cas ' . $i);
        }
    }
}

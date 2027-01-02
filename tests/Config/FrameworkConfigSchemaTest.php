<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\FrameworkConfigSchema;
use MonkeysLegion\Env\Contracts\EnvBootstrapperInterface;
use MonkeysLegion\Env\Contracts\EnvRepositoryInterface;
use MonkeysLegion\Mlc\Exception\SchemaValidationException;
use MonkeysLegion\Mlc\Loader;
use MonkeysLegion\Mlc\Parsers\MlcParser;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(FrameworkConfigSchema::class)]
final class FrameworkConfigSchemaTest extends TestCase
{
    public function testStockSkeletonSourcesAndMergedSnapshotPassStrictValidation(): void
    {
        $root = getenv('ML_SKELETON_ROOT');
        if ($root === false || $root === '') {
            $root = dirname(__DIR__, 4);
            if (!is_file($root . '/config/observability.mlc')) {
                self::markTestSkipped('Set ML_SKELETON_ROOT to a Phase 1 skeleton checkout.');
            }
        }
        $root = realpath($root);
        self::assertNotFalse($root, 'ML_SKELETON_ROOT must identify an existing checkout.');
        $configDir = $root . '/config';
        $files = glob($configDir . '/*.mlc');
        self::assertIsArray($files);
        $names = [];
        foreach ($files as $file) {
            $name = basename($file, '.mlc');
            if (!str_ends_with($name, '.example')) {
                $names[] = $name;
            }
        }
        self::assertContains('app', $names);
        self::assertContains('observability', $names);
        self::assertContains('security', $names);

        // Resolve real stock defaults without reading the checkout's .env or host environment.
        $repo = $this->createStub(EnvRepositoryInterface::class);
        $repo->method('get')->willReturnArgument(1);
        $env = $this->createStub(EnvBootstrapperInterface::class);
        $env->method('isBooted')->willReturn(true);
        $env->method('getRepository')->willReturn($repo);
        $loader = new Loader(new MlcParser($env, $root), $configDir);
        $schema = FrameworkConfigSchema::create(true);
        $document = $schema->toJsonSchema();

        // Validate each source too: a later file must not hide a coverage gap.
        foreach ($names as $name) {
            $source = $loader->loadOne($name, useCache: false)->toArray();
            self::assertSame([], $schema->validate($source), $name);
            $this->assertCovered($source, $document, '', $name);
        }
        $merged = $loader->load($names, useCache: false)->toArray();
        self::assertSame([], $schema->validate($merged));
        self::assertTrue($merged['logging']['enabled']);
        self::assertTrue($merged['logging']['structured']);
        self::assertNull($merged['app']['key']);
        self::assertNull($merged['auth']['jwt_secret']);
    }

    public function testLiteralProviderConfigReadsAreDeclaredOrExplicitlyOpen(): void
    {
        $schema = FrameworkConfigSchema::create(true)->toJsonSchema();
        // Logger handlers support both strings and objects; the schema has no union field.
        $openPaths = ['logging.handlers'];
        $files = glob(__DIR__ . '/../../src/Config/Providers/*Provider.php');
        self::assertNotFalse($files);
        $count = 0;
        foreach ($files as $file) {
            $source = file_get_contents($file);
            self::assertNotFalse($source);
            preg_match_all(
                '~\$(?:mlc|config)->get(?:String|Int|Bool|Float|Array)?\(\s*([\x22\x27])([\w.-]+)\1~',
                $source,
                $matches,
            );
            foreach (array_unique($matches[2]) as $path) {
                $count++;
                if (in_array($path, $openPaths, true)) {
                    continue;
                }
                $node = $schema;
                foreach (explode('.', $path) as $part) {
                    $node = $node['properties']->{$part} ?? null;
                    self::assertIsArray($node, basename($file) . " reads undeclared config path {$path}");
                }
            }
        }
        self::assertGreaterThan(100, $count);
    }

    /**
     * Open maps intentionally leave some children to their consumers. Elsewhere,
     * requiring a declared property catches omissions even under the open root.
     *
     * @param array<array-key, mixed> $data
     * @param array<string, mixed> $schema
     */
    private function assertCovered(array $data, array $schema, string $path, string $source): void
    {
        if (in_array($path, ['/security/csp/directives', '/mcp/scan'], true)
            || preg_match('~^/database/connections/[^/]+/dsn$~D', $path) === 1) {
            self::assertSame('object', $schema['type']);
            return;
        }

        foreach ($data as $key => $value) {
            $childPath = $path . '/' . $key;
            $child = $schema['items'] ?? $schema['properties']->{$key} ?? null;
            self::assertIsArray($child, "No schema coverage for {$childPath} in {$source}");
            if (is_array($value)) {
                $this->assertCovered($value, $child, $childPath, $source);
            }
        }
    }

    /** @param array<string, mixed> $config */
    #[DataProvider('fixedObjects')]
    public function testStrictModeRejectsUnknownKeysInFixedObjects(array $config, string $path): void
    {
        $violations = FrameworkConfigSchema::create(true)->violations($config);
        self::assertCount(1, $violations);
        self::assertSame('unknown', $violations[0]->code);
        self::assertSame($path, $violations[0]->path);
        self::assertSame([], FrameworkConfigSchema::create(false)->violations($config));
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function fixedObjects(): iterable
    {
        yield 'security' => [['security' => ['csfr' => []]], '/security/csfr'];
        yield 'csrf' => [['security' => ['csrf' => ['exept' => []]]], '/security/csrf/exept'];
        yield 'CSP settings' => [['security' => ['csp' => ['enbaled' => true]]], '/security/csp/enbaled'];
        yield 'session cookie' => [['session' => ['cookie' => ['sameSite' => 'Lax']]], '/session/cookie/sameSite'];
        yield 'PHP logging' => [['logging' => ['php_errors' => ['dispaly' => 'stderr']]], '/logging/php_errors/dispaly'];
        yield 'middleware settings' => [['middleware' => ['aliasses' => []]], '/middleware/aliasses'];
        yield 'SQS store' => [['queue' => ['stores' => ['sqs' => ['wait_seconds' => 1]]]], '/queue/stores/sqs/wait_seconds'];
        yield 'SMS settings' => [['notifications' => ['sms' => ['twilio' => ['token' => '']]]], '/notifications/sms/twilio/token'];
        yield 'push settings' => [['notifications' => ['push' => ['apns' => ['sand_box' => true]]]], '/notifications/push/apns/sand_box'];
        yield 'CSV settings' => [['serializer' => ['csv' => ['escape_formula' => true]]], '/serializer/csv/escape_formula'];
        yield 'built-in store' => [['queue' => ['stores' => ['redis' => ['passwrod' => '']]]], '/queue/stores/redis/passwrod'];
        yield 'built-in connection' => [
            ['database' => ['connections' => ['mysql' => ['hst' => 'localhost']]]],
            '/database/connections/mysql/hst',
        ];
        yield 'locale options' => [['i18n' => ['suppported_locales' => []]], '/i18n/suppported_locales'];
        yield 'routing options' => [['routing' => ['global_midleware' => []]], '/routing/global_midleware'];
        yield 'list element' => [['openapi' => ['servers' => [['urll' => '/']]]], '/openapi/servers/0/urll'];
    }

    public function testPartialConfigsAndExtensionMapsRemainOpenButKeepTheirShape(): void
    {
        $schema = FrameworkConfigSchema::create(true);
        self::assertSame([], $schema->validate([]));
        self::assertSame([], $schema->validate([
            'application' => ['custom_field' => 'value'],
            'apex' => ['provider' => 'openai'],
            'i18n' => ['locale' => 'fr', 'fallback' => 'en', 'path' => 'lang', 'supported_locales' => ['en', 'fr']],
            'routing' => ['global_middleware' => ['language'], 'middleware_groups' => ['project' => ['auth']]],
            'app' => ['key' => null],
            'cors' => ['allow_origin' => [], 'allow_credentials' => false],
            'security' => [
                'trusted_proxy_header' => 'none',
                'headers' => ['preset' => 'api'],
                'csp' => ['directives' => ['worker_src' => ["'self'"], 'upgrade_insecure_requests' => '']],
            ],
            'middleware' => ['aliases' => ['project' => 'App\\Middleware\\Example']],
            'database' => ['connections' => ['read_only' => ['driver' => 'pgsql', 'custom_option' => true]]],
            'logging' => [
                'channels' => ['audit' => ['driver' => 'custom', 'custom_option' => true]],
                'handlers' => ['stdout', ['type' => 'stream', 'stream' => 'php://stderr']],
            ],
            'services' => ['custom' => ['option' => 'value']],
            'queue' => ['routing' => ['App\\Job\\Example' => ['queue' => 'example']]],
            'mcp' => ['scan' => ['directories' => [['path' => 'app/Mcp', 'namespace' => 'App\\Mcp']]]],
        ]));

        foreach ([['not an object'], ['auth' => true]] as $aliases) {
            $violations = $schema->violations(['middleware' => ['aliases' => $aliases]]);
            self::assertCount(1, $violations);
            self::assertSame('/middleware/aliases' . (isset($aliases['auth']) ? '/auth' : ''), $violations[0]->path);
            self::assertSame('type', $violations[0]->code);
        }
    }

    public function testInvalidValuesAreNotIncludedInDiagnostics(): void
    {
        $marker = 'fixture-value-must-not-be-logged';
        $config = [
            'app' => ['key' => [$marker]],
            'auth' => ['jwt_secret' => [$marker]],
            'cors' => ['max_age' => -1],
            'security' => ['trusted_proxy_header' => $marker],
            'mail' => ['drivers' => ['smtp' => ['password' => [$marker]]]],
            'notifications' => ['slack' => ['webhook_url' => [$marker]]],
            'devtools' => ['production' => ['sample_rate' => 1.5]],
        ];
        $schema = FrameworkConfigSchema::create(false);
        $violations = $schema->violations($config);
        self::assertSame([
            '/app/key' => 'type',
            '/auth/jwt_secret' => 'type',
            '/cors/max_age' => 'minimum',
            '/devtools/production/sample_rate' => 'maximum',
            '/mail/drivers/smtp/password' => 'type',
            '/notifications/slack/webhook_url' => 'type',
            '/security/trusted_proxy_header' => 'enum',
        ], array_column($violations, 'code', 'path'));
        self::assertStringNotContainsString($marker, implode('; ', $schema->validate($config)));
        try {
            $schema->assertValid($config);
            self::fail('Expected invalid configuration to be rejected.');
        } catch (SchemaValidationException $exception) {
            self::assertStringNotContainsString($marker, $exception->getMessage());
            self::assertEquals($violations, $exception->violations);
        }
    }
}

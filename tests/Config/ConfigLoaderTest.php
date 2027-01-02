<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\ConfigLoader;
use MonkeysLegion\Mlc\Config as MlcConfig;
use MonkeysLegion\Mlc\Exception\SchemaValidationException;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ConfigLoader::class)]
final class ConfigLoaderTest extends TestCase
{
    private string $root;
    private string $configDir;
    private string $cachePath;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/ml-config-' . bin2hex(random_bytes(8));
        $this->configDir = $this->root . '/config';
        $this->cachePath = $this->root . '/var/cache/config.compiled.php';
        self::assertTrue(mkdir($this->configDir, 0700, true));
    }

    protected function tearDown(): void
    {
        $entries = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($entries as $entry) {
            if ($entry->isDir() && !$entry->isLink()) {
                rmdir($entry->getPathname());
            } else {
                unlink($entry->getPathname());
            }
        }
        rmdir($this->root);
    }

    public function testReturnsEmptyConfigForMissingDirectory(): void
    {
        $result = ConfigLoader::loadMlc('/nonexistent/path/config');

        $this->assertInstanceOf(MlcConfig::class, $result);
    }

    public function testReturnsEmptyConfigForEmptyDirectory(): void
    {
        $result = ConfigLoader::loadMlc($this->configDir);

        $this->assertInstanceOf(MlcConfig::class, $result);
    }

    public function testSkipsExampleFiles(): void
    {
        file_put_contents($this->configDir . '/app.mlc.example', "name = TestApp\n");

        $result = ConfigLoader::loadMlc($this->configDir);

        $this->assertInstanceOf(MlcConfig::class, $result);
    }

    #[BackupGlobals(true)]
    public function testCompileAndRuntimeShareTheMlcSnapshot(): void
    {
        $_ENV['APP_ENV'] = 'local';
        $_ENV['FIXTURE_CACHE_SECRET'] = 'fixture-secret';
        $source = $this->configDir . '/app.mlc';
        file_put_contents($source, "fixture {\n  secret = \${FIXTURE_CACHE_SECRET}\n}\n");
        file_put_contents($this->configDir . '/app.php', '<?php throw new \RuntimeException("Not MLC");');

        $umask = umask(0);
        try {
            self::assertSame($this->cachePath, ConfigLoader::compile($this->configDir));
        } finally {
            umask($umask);
        }
        self::assertSame(0600, fileperms($this->cachePath) & 0777);
        self::assertSame(0700, fileperms(dirname($this->cachePath)) & 0777);
        self::assertSame(['fixture' => ['secret' => 'fixture-secret']], require $this->cachePath);

        $_ENV['APP_ENV'] = 'production';
        file_put_contents($source, "fixture {\n  secret = changed\n}\n");
        self::assertSame('fixture-secret', ConfigLoader::loadMlc($this->configDir)->getString('fixture.secret'));
        self::assertSame('changed', ConfigLoader::loadMlc($this->configDir, useCache: false)->getString('fixture.secret'));

        self::assertSame($this->cachePath, ConfigLoader::compile($this->configDir));
        self::assertSame('changed', ConfigLoader::loadMlc($this->configDir)->getString('fixture.secret'));
        self::assertTrue(ConfigLoader::clearCache($this->configDir));
        self::assertFalse(ConfigLoader::clearCache($this->configDir));
        self::assertFileDoesNotExist($this->cachePath);
    }

    #[BackupGlobals(true)]
    public function testNotificationProviderEnvPreservesTextInCompiledAndUncachedConfig(): void
    {
        $_ENV['APP_ENV'] = 'production';
        $_ENV['TWILIO_FROM'] = '+15005550006';
        $_ENV['VONAGE_API_KEY'] = '0012345';
        $_ENV['VONAGE_FROM'] = 'fallback';
        $_ENV['FCM_CREDENTIALS'] = '{"project_id":"fixture"}';
        file_put_contents($this->configDir . '/notifications.mlc', <<<'MLC'
            notifications {
                sms {
                    twilio {
                        from = null
                    }
                    vonage {
                        from = "configured"
                        api_key = null
                    }
                }
                push {
                    fcm {
                        credentials = null
                    }
                }
            }
            MLC);

        ConfigLoader::compile($this->configDir);
        foreach ([false, true] as $useCache) {
            $config = ConfigLoader::loadMlc($this->configDir, $useCache);
            self::assertSame('+15005550006', $config->get('notifications.sms.twilio.from'));
            self::assertSame('0012345', $config->get('notifications.sms.vonage.api_key'));
            self::assertSame('configured', $config->get('notifications.sms.vonage.from'));
            self::assertSame('{"project_id":"fixture"}', $config->get('notifications.push.fcm.credentials'));
        }
    }

    #[BackupGlobals(true)]
    public function testExplicitNotificationEnvReferencesPreserveText(): void
    {
        $_ENV['APP_ENV'] = 'production';
        $_ENV['TWILIO_FROM'] = '+15005550006';
        $_ENV['VONAGE_API_KEY'] = 'different';
        $_ENV['CUSTOM_VONAGE_KEY'] = '0012345';
        $_ENV['FCM_CREDENTIALS'] = '{"project_id":"fixture"}';
        file_put_contents($this->configDir . '/notifications.mlc', <<<'MLC'
            notifications {
                sms {
                    twilio {
                        from = ${TWILIO_FROM}
                    }
                    vonage {
                        api_key = env(CUSTOM_VONAGE_KEY)
                    }
                }
                push {
                    fcm {
                        credentials = ${FCM_CREDENTIALS}
                    }
                }
            }
            MLC);

        ConfigLoader::compile($this->configDir);
        foreach ([false, true] as $useCache) {
            $config = ConfigLoader::loadMlc($this->configDir, $useCache);
            self::assertSame('+15005550006', $config->get('notifications.sms.twilio.from'));
            self::assertSame('0012345', $config->get('notifications.sms.vonage.api_key'));
            self::assertSame('{"project_id":"fixture"}', $config->get('notifications.push.fcm.credentials'));
        }
    }

    #[BackupGlobals(true)]
    public function testInvalidSourcesDoNotCreateOrOverwriteACache(): void
    {
        $_ENV['APP_ENV'] = 'production';
        $source = $this->configDir . '/cors.mlc';
        file_put_contents($source, "cors {\n  max_age = -1\n}\n");
        try {
            ConfigLoader::loadMlc($this->configDir);
            self::fail('Expected strict production schema validation.');
        } catch (SchemaValidationException) {
            self::assertFileDoesNotExist($this->cachePath);
        }

        file_put_contents($source, "cors {\n  max_age = 30\n}\n");
        ConfigLoader::loadMlc($this->configDir);
        self::assertSame(0600, fileperms($this->cachePath) & 0777);
        $before = file_get_contents($this->cachePath);

        $_ENV['APP_ENV'] = 'local';
        // A later source must not bypass strict validation of the merged snapshot.
        file_put_contents(
            $this->configDir . '/z-overlay.mlc',
            "security {\n    csrf {\n        exept = [\"/api\"]\n    }\n}\n",
        );
        try {
            ConfigLoader::compile($this->configDir);
            self::fail('Expected a nested unknown key in the overlay to be rejected.');
        } catch (SchemaValidationException $exception) {
            self::assertSame('/security/csrf/exept', $exception->violations[0]->path);
            self::assertSame('unknown', $exception->violations[0]->code);
        } finally {
            self::assertSame($before, file_get_contents($this->cachePath));
        }
    }

    public function testFailedRenameLeavesNoTemporaryArtifacts(): void
    {
        file_put_contents($this->configDir . '/app.mlc', "fixture {\n  value = valid\n}\n");
        self::assertTrue(mkdir($this->cachePath, 0700, true));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Could not replace the configuration cache.');
        try {
            ConfigLoader::compile($this->configDir);
        } finally {
            self::assertSame(['.', '..', 'config.compiled.php'], scandir(dirname($this->cachePath)));
            self::assertDirectoryExists($this->cachePath);
        }
    }

    #[BackupGlobals(true)]
    public function testRuntimeRebuildsAnInsecureLegacyCacheWithoutExecutingIt(): void
    {
        $_ENV['APP_ENV'] = 'production';
        file_put_contents($this->configDir . '/app.mlc', "fixture {\n  value = source\n}\n");
        self::assertTrue(mkdir(dirname($this->cachePath), 0700, true));
        file_put_contents($this->cachePath, '<?php throw new \RuntimeException("Insecure cache executed");');
        chmod($this->cachePath, 0644);

        self::assertSame('source', ConfigLoader::loadMlc($this->configDir)->getString('fixture.value'));
        self::assertSame(0600, fileperms($this->cachePath) & 0777);
    }

    public function testCompileAndClearDoNotFollowCacheFileSymlinks(): void
    {
        file_put_contents($this->configDir . '/app.mlc', "fixture {\n  value = source\n}\n");
        self::assertTrue(mkdir(dirname($this->cachePath), 0700, true));
        $target = $this->root . '/unrelated';
        file_put_contents($target, 'untouched');
        self::assertTrue(symlink($target, $this->cachePath));

        ConfigLoader::compile($this->configDir);
        self::assertFalse(is_link($this->cachePath));
        self::assertSame('untouched', file_get_contents($target));

        unlink($this->cachePath);
        self::assertTrue(symlink($target, $this->cachePath));
        self::assertTrue(ConfigLoader::clearCache($this->configDir));
        self::assertFalse(is_link($this->cachePath));
        self::assertSame('untouched', file_get_contents($target));
    }

    public function testCacheMaintenanceRejectsLinkedCacheDirectories(): void
    {
        file_put_contents($this->configDir . '/app.mlc', "fixture {\n  value = source\n}\n");
        $target = $this->root . '/unrelated';
        self::assertTrue(mkdir($target, 0700));
        self::assertTrue(mkdir($this->root . '/var', 0700));
        self::assertTrue(symlink($target, dirname($this->cachePath)));
        file_put_contents($target . '/config.compiled.php', 'untouched');

        foreach (['compile', 'clearCache'] as $operation) {
            try {
                ConfigLoader::$operation($this->configDir);
                self::fail('Expected the linked cache directory to be rejected.');
            } catch (\RuntimeException $e) {
                self::assertSame('Configuration cache directory must not be a symbolic link.', $e->getMessage());
            }
            self::assertSame('untouched', file_get_contents($target . '/config.compiled.php'));
        }
    }

    public function testDiscoverConfigNamesReturnsSortedUnique(): void
    {
        // Create some .mlc files
        file_put_contents($this->configDir . '/database.mlc', "driver = mysql\n");
        file_put_contents($this->configDir . '/app.mlc', "name = Test\n");
        file_put_contents($this->configDir . '/app.mlc.example', "name = Example\n");

        // Use reflection to test the private method
        $method = new \ReflectionMethod(ConfigLoader::class, 'discoverConfigNames');

        $result = $method->invoke(null, $this->configDir);

        $this->assertIsArray($result);
        $this->assertContains('app', $result);
        $this->assertContains('database', $result);
        // Examples should be excluded
        $this->assertNotContains('app.mlc.example', $result);
        // Should be sorted
        $this->assertSame($result, array_values(array_unique($result)));
    }
}

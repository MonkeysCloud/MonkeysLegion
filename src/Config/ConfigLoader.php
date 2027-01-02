<?php

declare(strict_types=1);

namespace MonkeysLegion\Config;

use MonkeysLegion\Env\EnvManager;
use MonkeysLegion\Env\Loaders\DotenvLoader;
use MonkeysLegion\Env\Repositories\NativeEnvRepository;
use MonkeysLegion\Mlc\Config as MlcConfig;
use MonkeysLegion\Mlc\Loader;
use MonkeysLegion\Mlc\Parsers\MlcParser;

/**
 * MLC configuration loader for MonkeysLegion v2.
 *
 * Uses the MLC package's Loader + MlcParser + Env package for full
 * env() resolution and file parsing.
 *
 * Loading cascade:
 *   1. Load all named configs (app, database, auth, etc.)
 *   2. Production: compile to PHP for OPcache optimization
 */
final class ConfigLoader
{
    private const array NOTIFICATION_ENV_FIELDS = [
        ['sms', 'twilio', ['account_sid' => 'TWILIO_ACCOUNT_SID', 'auth_token' => 'TWILIO_AUTH_TOKEN', 'from' => 'TWILIO_FROM']],
        ['sms', 'vonage', ['api_key' => 'VONAGE_API_KEY', 'api_secret' => 'VONAGE_API_SECRET', 'from' => 'VONAGE_FROM']],
        ['push', 'fcm', ['credentials' => 'FCM_CREDENTIALS']],
        ['push', 'apns', ['team_id' => 'APNS_TEAM_ID', 'key_id' => 'APNS_KEY_ID', 'topic' => 'APNS_TOPIC', 'private_key' => 'APNS_PRIVATE_KEY']],
    ];

    /**
     * Load all MLC configuration files from the given directory.
     */
    public static function loadMlc(string $configDir, bool $useCache = true): MlcConfig
    {
        $configDir = rtrim($configDir, '/\\');
        if (!is_dir($configDir)) {
            return new MlcConfig([]);
        }

        $envManager = self::bootEnvironment($configDir);
        $production = $envManager->get('APP_ENV', 'production') === 'production';
        $cache = new CompiledConfigCache(dirname($configDir));

        if ($useCache && $production && ($data = $cache->load()) !== null) {
            self::validate($data, true);
            return new MlcConfig($data);
        }

        $names = self::discoverConfigNames($configDir);
        if ($names === []) {
            return new MlcConfig([]);
        }

        $config = self::loadSources($configDir, $envManager, $names);
        self::validate($config->toArray(), $production);

        if ($useCache && $production) {
            try {
                $cache->store($config->toArray());
            } catch (\RuntimeException) {
                // Cache availability must not prevent boot with validated source config.
                error_log('Could not write the compiled configuration cache.');
            }
        }

        return $config;
    }

    /** Rebuild the runtime cache from source, with strict schema validation in any environment. */
    public static function compile(string $configDir): string
    {
        $configDir = rtrim($configDir, '/\\');
        if (!is_dir($configDir)) {
            throw new \RuntimeException('Configuration directory does not exist.');
        }

        $names = self::discoverConfigNames($configDir);
        if ($names === []) {
            throw new \RuntimeException('No MLC configuration files found.');
        }

        $config = self::loadSources($configDir, self::bootEnvironment($configDir), $names);
        $data = $config->toArray();
        self::validate($data, true);

        $cache = new CompiledConfigCache(dirname($configDir));
        $cache->store($data);

        return $cache->path();
    }

    /** Remove only the runtime config artifact, even if the source directory is missing. */
    public static function clearCache(string $configDir): bool
    {
        return (new CompiledConfigCache(dirname(rtrim($configDir, '/\\'))))->clear();
    }

    private static function bootEnvironment(string $configDir): EnvManager
    {
        $envManager = new EnvManager(
            loader: new DotenvLoader(),
            repository: new NativeEnvRepository(),
        );
        $envManager->boot(dirname($configDir));

        return $envManager;
    }

    /** @param list<string> $names */
    private static function loadSources(string $configDir, EnvManager $envManager, array $names): MlcConfig
    {
        $rootPath = dirname($configDir);

        $rawEnvPaths = [];
        foreach (self::NOTIFICATION_ENV_FIELDS as [$channel, $provider, $fields]) {
            foreach (array_keys($fields) as $field) {
                $rawEnvPaths[] = "notifications.{$channel}.{$provider}.{$field}";
            }
        }

        $parser = new MlcParser(
            envBootstrapper: $envManager,
            root: $rootPath,
            rawEnvPaths: $rawEnvPaths,
        );

        $loader = new Loader(
            parser: $parser,
            baseDir: $configDir,
        );

        $data = $loader->load($names, useCache: false)->toArray();

        // Supply the standard environment variables for null credential placeholders.
        $notifications = $data['notifications'] ?? null;
        if (!is_array($notifications)) {
            return new MlcConfig($data);
        }

        foreach (self::NOTIFICATION_ENV_FIELDS as [$channel, $provider, $fields]) {
            $channelConfig = $notifications[$channel] ?? null;
            if (!is_array($channelConfig) || !is_array($providerConfig = $channelConfig[$provider] ?? null)) {
                continue;
            }
            foreach ($fields as $field => $variable) {
                $current = $providerConfig[$field] ?? null;
                if (($current === null || $current === '') && ($value = $envManager->get($variable, null)) !== null && $value !== '') {
                    $providerConfig[$field] = $value;
                }
            }
            $channelConfig[$provider] = $providerConfig;
            $notifications[$channel] = $channelConfig;
        }
        $data['notifications'] = $notifications;

        return new MlcConfig($data);
    }

    /** @param array<array-key, mixed> $data */
    private static function validate(array $data, bool $production): void
    {
        $schema = FrameworkConfigSchema::create(true);
        if ($production) {
            $schema->assertValid($data);
            return;
        }

        foreach ($schema->validate($data) as $violation) {
            error_log('Config schema: ' . $violation);
        }
    }

    /**
     * Discover config names from .mlc files in a directory.
     *
     * @return list<string>
     */
    private static function discoverConfigNames(string $configDir): array
    {
        $files = glob($configDir . '/*.mlc', GLOB_ERR);
        if ($files === false) {
            throw new \RuntimeException('Could not list MLC configuration files.');
        }
        $names = [];

        foreach ($files as $file) {
            $basename = basename($file, '.mlc');

            // Skip examples
            if (str_ends_with($basename, '.example')) {
                continue;
            }

            $names[] = $basename;
        }

        sort($names);

        return array_values(array_unique($names));
    }
}

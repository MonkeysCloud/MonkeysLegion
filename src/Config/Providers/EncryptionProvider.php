<?php

declare(strict_types=1);

namespace MonkeysLegion\Config\Providers;

use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\KeyRing;
use MonkeysLegion\Env\Repositories\NativeEnvRepository;
use MonkeysLegion\Mlc\Config;
use Psr\Container\ContainerInterface;

final class EncryptionProvider extends AbstractServiceProvider
{
    public function getDefinitions(): array
    {
        return [
            KeyRing::class => static function (ContainerInterface $container): KeyRing {
                $env = new NativeEnvRepository();
                // Prefer runtime keys over a potentially stale compiled config. Previous keys
                // are environment-only and should not be copied into config cache files.
                $active = $env->get('APP_KEY', null) ?? $container->get(Config::class)->getString('app.key', '') ?? '';
                $previous = $env->get('APP_PREVIOUS_KEYS', '') ?? '';
                return self::loadKeyRing($active, $previous);
            },
            Encrypter::class => static fn (ContainerInterface $container): Encrypter => new Encrypter(
                $container->get(KeyRing::class)->forCipher('encrypt'),
            ),
        ];
    }

    private static function loadKeyRing(
        #[\SensitiveParameter] string $active,
        #[\SensitiveParameter] string $previous,
    ): KeyRing {
        $roots = $previous === '' ? [] : array_map(trim(...), explode(',', $previous));
        if (count($roots) > 8 || in_array('', $roots, true)) {
            throw new \InvalidArgumentException('APP_PREVIOUS_KEYS must contain up to eight comma-separated base64 keys.');
        }

        return KeyRing::fromBase64($active, $roots);
    }
}

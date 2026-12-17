<?php

declare(strict_types=1);

namespace MonkeysLegion\Config\Providers;

use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\Guard\SessionGuard;
use MonkeysLegion\Auth\Middleware\AuthenticationMiddleware;
use MonkeysLegion\Auth\Middleware\AuthorizationMiddleware;
use MonkeysLegion\Auth\Middleware\RateLimitMiddleware as AuthRateLimitMiddleware;
use MonkeysLegion\Auth\Policy\Gate;
use MonkeysLegion\Auth\RateLimit\InMemoryRateLimiter;
use MonkeysLegion\Auth\RateLimit\RedisRateLimiter;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use MonkeysLegion\Auth\Storage\RedisAuthState;
use MonkeysLegion\Auth\Storage\RedisChallengeReplayStore;
use MonkeysLegion\Auth\Storage\RedisTokenStorage;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Auth\OAuth\OAuthManager;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Env\Repositories\NativeEnvRepository;
use MonkeysLegion\Framework\Auth\DatabaseUserProvider;
use MonkeysLegion\Mlc\Config as MlcConfig;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseFactoryInterface;

/**
 * Authentication, authorization, guards, and RBAC provider.
 *
 * Uses the Auth package's AuthManager + Guard pattern.
 */
final class AuthProvider extends AbstractServiceProvider
{
    public static function validateJwtConfiguration(MlcConfig $config, string $environment): void
    {
        if (!in_array($environment, ['local', 'testing'], true)) {
            JwtService::validateHmacSecret(self::jwtSecret($config));
        }
    }

    private static function jwtSecret(MlcConfig $config): string
    {
        // An explicit environment key takes precedence over any compiled config.
        return (new NativeEnvRepository())->get('JWT_SECRET', null)
            ?? $config->getString('auth.jwt_secret', '') ?? '';
    }

    private static function useMemoryState(MlcConfig $config): bool
    {
        // Match the JWT production boundary. Compiled MLC must not opt into memory.
        $environment = (new NativeEnvRepository())->get('APP_ENV', 'production');
        $local = in_array($environment, ['local', 'testing'], true);
        $driver = $config->getString('auth.state.driver') ?? ($local ? 'memory' : 'redis');

        return match ($driver) {
            'redis' => false,
            'memory' => $local ? true : throw new \LogicException('In-memory auth state is only allowed in local or testing.'),
            default => throw new \LogicException('Unsupported auth state driver. Expected redis or memory.'),
        };
    }

    public function getDefinitions(): array
    {
        $definitions = [
            /* Password Hasher */
            PasswordHasher::class => static function ($c): PasswordHasher {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                $algorithm = match ($mlc->getString('auth.password.algorithm', 'default')) {
                    'bcrypt'   => PASSWORD_BCRYPT,
                    'argon2id' => PASSWORD_ARGON2ID,
                    default    => null,
                };

                return new PasswordHasher(
                    algorithm: $algorithm,
                    bcryptCost: $mlc->getInt('auth.password.cost', 12) ?? 12,
                );
            },

            /* JWT Service */
            JwtService::class => static function ($c): JwtService {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new JwtService(
                    secret: self::jwtSecret($mlc),
                    accessTtl: $mlc->getInt('auth.access_ttl', 1800) ?? 1800,
                    refreshTtl: $mlc->getInt('auth.refresh_ttl', 604800) ?? 604800,
                    leeway: $mlc->getInt('auth.jwt_leeway', 60) ?? 60,
                    nbfSkew: $mlc->getInt('auth.nbf_skew', 0) ?? 0,
                    issuer: $mlc->getString('auth.issuer'),
                    audience: $mlc->getString('auth.audience'),
                );
            },

            /* Shared Auth State */
            RedisAuthState::class => static function ($c): RedisAuthState {
                if (!extension_loaded('redis')) {
                    throw new \LogicException('Shared auth state requires ext-redis.');
                }

                // Dedicated client: validate setup, and do not inherit cache/session client options.
                $config = $c->get(MlcConfig::class);
                $redis = new \Redis();
                $timeout = $config->getFloat('redis.timeout', 2.0) ?? 2.0;
                $password = $config->getString('redis.password');
                $database = $config->getInt('redis.database', 0) ?? 0;
                $prefix = $config->getString('redis.prefix', '') ?? '';
                if (!$redis->connect(
                    $config->getString('redis.host', '127.0.0.1') ?? '127.0.0.1',
                    $config->getInt('redis.port', 6379) ?? 6379,
                    $timeout,
                    read_timeout: $timeout,
                ) || ($password !== null && $password !== '' && !$redis->auth($password))
                    || ($database !== 0 && !$redis->select($database))
                    || ($prefix !== '' && !$redis->setOption(\Redis::OPT_PREFIX, $prefix))
                    || $redis->ping() === false
                ) {
                    throw new \RuntimeException('Redis is not available with the configured auth state settings.');
                }

                return new RedisAuthState($redis, $config->getString('auth.state.prefix') ?? 'auth:');
            },

            RateLimiterInterface::class => static fn($c): RateLimiterInterface =>
                self::useMemoryState($c->get(MlcConfig::class))
                    ? new InMemoryRateLimiter()
                    : new RedisRateLimiter($c->get(RedisAuthState::class)),

            ChallengeReplayStoreInterface::class => static fn($c): ChallengeReplayStoreInterface =>
                self::useMemoryState($c->get(MlcConfig::class))
                    ? new InMemoryTokenStorage()
                    : new RedisChallengeReplayStore($c->get(RedisAuthState::class)),

            /* User Provider */
            UserProviderInterface::class => static function ($c): UserProviderInterface {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new DatabaseUserProvider(
                    connection: $c->get(ConnectionInterface::class),
                    table: $mlc->getString('auth.users.table', 'users') ?? 'users',
                    modelClass: $mlc->getString('auth.users.model', 'App\\Entity\\User') ?? 'App\\Entity\\User',
                    passwordColumn: $mlc->getString('auth.users.password_column', 'password') ?? 'password',
                );
            },

            /* Token Storage */
            TokenStorageInterface::class => static fn($c): TokenStorageInterface =>
                self::useMemoryState($c->get(MlcConfig::class))
                    ? new InMemoryTokenStorage()
                    : new RedisTokenStorage($c->get(RedisAuthState::class)),

            /* Two-Factor */
            TotpProvider::class => fn(): TotpProvider => new TotpProvider(),

            /* OAuth Manager (Socialite) */
            OAuthManager::class => static function ($c): OAuthManager {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                $manager = new OAuthManager();

                // Register enabled providers from config/services.mlc
                $providers = $mlc->getArray('services.oauth', []) ?? [];
                foreach (array_keys($providers) as $name) {
                    $config = $mlc->getArray("services.oauth.{$name}", []) ?? [];
                    $clientId = $config['client_id'] ?? '';
                    $clientSecret = $config['client_secret'] ?? '';
                    $redirectUri = $config['redirect_uri'] ?? '';

                    if ($clientId === '' || $clientSecret === '') {
                        continue; // Skip unconfigured providers
                    }

                    $manager->register($name, $clientId, $clientSecret, $redirectUri);
                }

                return $manager;
            },

            /* Core Auth Service */
            AuthService::class => static function ($c): AuthService {
                return new AuthService(
                    users: $c->get(UserProviderInterface::class),
                    hasher: $c->get(PasswordHasher::class),
                    jwt: $c->get(JwtService::class),
                    tokenStorage: $c->get(TokenStorageInterface::class),
                    rateLimiter: $c->get(RateLimiterInterface::class),
                    twoFactor: $c->get(TotpProvider::class),
                    events: $c->has(EventDispatcherInterface::class)
                        ? $c->get(EventDispatcherInterface::class) : null,
                    challengeReplayStore: $c->get(ChallengeReplayStoreInterface::class),
                    totpReplayStore: $c->get(ChallengeReplayStoreInterface::class),
                );
            },

            /* Auth Manager (multi-guard) */
            AuthManager::class => static function ($c): AuthManager {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                $defaultGuard = $mlc->getString('auth.default_guard', 'jwt') ?? 'jwt';
                $manager = new AuthManager($defaultGuard);

                // Register JWT guard
                $manager->register('jwt', new JwtGuard(
                    jwt: $c->get(JwtService::class),
                    users: $c->get(UserProviderInterface::class),
                    tokenStorage: $c->get(TokenStorageInterface::class),
                ));

                // Register Session guard if session manager is available
                if ($c->has(\MonkeysLegion\Session\SessionManager::class)) {
                    $manager->register('session', new SessionGuard(
                        session: $c->get(\MonkeysLegion\Session\SessionManager::class),
                        users: $c->get(UserProviderInterface::class),
                    ));
                }

                return $manager;
            },

            /* Gate */
            Gate::class => fn(): Gate => new Gate(),

            /* Authentication Middleware */
            AuthenticationMiddleware::class => static function ($c): AuthenticationMiddleware {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new AuthenticationMiddleware(
                    manager: $c->get(AuthManager::class),
                    responseFactory: $c->get(ResponseFactoryInterface::class),
                    defaultGuard: $mlc->getString('auth.default_guard', 'jwt') ?? 'jwt',
                );
            },

            /* Authorization Middleware */
            AuthorizationMiddleware::class => fn($c): AuthorizationMiddleware => new AuthorizationMiddleware(
                gate: $c->get(Gate::class),
            ),

            /* Auth Rate Limit Middleware */
            AuthRateLimitMiddleware::class => static function ($c): AuthRateLimitMiddleware {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new AuthRateLimitMiddleware(
                    limiter: $c->get(RateLimiterInterface::class),
                    maxAttempts: $mlc->getInt('auth.rate_limit.max_attempts', 60) ?? 60,
                    decaySeconds: $mlc->getInt('auth.rate_limit.lockout_seconds', 60) ?? 60,
                );
            },
        ];

        if (class_exists(\MonkeysLegion\WebAuthn\Storage\RedisChallengeStorage::class)) {
            $definitions[\MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface::class] =
                static function ($c): \MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface {
                    $config = $c->get(MlcConfig::class);
                    if (self::useMemoryState($config)) {
                        return new \MonkeysLegion\WebAuthn\Storage\InMemoryChallengeStorage();
                    }

                    if (!extension_loaded('redis')) {
                        throw new \LogicException('Shared WebAuthn challenges require ext-redis.');
                    }
                    return new \MonkeysLegion\WebAuthn\Storage\RedisChallengeStorage(
                        $c->get(\Redis::class),
                        ($config->getString('redis.prefix') ?? '') . 'webauthn:challenge:',
                    );
                };
        }

        return $definitions;
    }
}

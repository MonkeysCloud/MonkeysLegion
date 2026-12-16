<?php

declare(strict_types=1);

namespace MonkeysLegion\Config\Providers;

use MonkeysLegion\Database\Contracts\ConnectionManagerInterface;
use MonkeysLegion\Http\Middleware\SessionCsrfMiddleware;
use MonkeysLegion\Session\Contracts\SessionInterface;
use Psr\Http\Message\ServerRequestInterface;
use MonkeysLegion\Mlc\Config as MlcConfig;
use MonkeysLegion\Session\Contracts\SessionDriverInterface;
use MonkeysLegion\Session\Factory\DriverFactory;
use MonkeysLegion\Session\Middleware\SessionMiddleware;
use MonkeysLegion\Session\Middleware\VerifyCsrfToken;
use MonkeysLegion\Session\NativeSerializer;
use MonkeysLegion\Session\SessionManager;

/**
 * Session driver, manager, middleware, and CSRF provider.
 *
 * HTTP-only. Uses DriverFactory::make() with correct config signatures.
 */
final class SessionProvider extends AbstractServiceProvider
{
    public function context(): string
    {
        return 'http';
    }

    public function getDefinitions(): array
    {
        return [
            SessionDriverInterface::class => static function ($c): SessionDriverInterface {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                $driverName = $mlc->getString('session.driver', 'file') ?? 'file';
                $lifetime = $mlc->getInt('session.lifetime', 7200) ?? 7200;

                $driverConfig = match ($driverName) {
                    'file' => [
                        'path'     => base_path($mlc->getString('session.file.path', 'var/sessions') ?? 'var/sessions'),
                        'lifetime' => $lifetime,
                    ],
                    'database' => [
                        'connection' => $c->get(ConnectionManagerInterface::class),
                        'table'      => $mlc->getString('session.database.table', 'sessions') ?? 'sessions',
                        'lifetime'   => $lifetime,
                    ],
                    'redis' => [
                        'redis'    => $c->get(\Redis::class),
                        'prefix'   => $mlc->getString('session.redis.prefix', 'session:') ?? 'session:',
                        'lifetime' => $lifetime,
                    ],
                    default => throw new \InvalidArgumentException(
                        sprintf('Unsupported session driver "%s". Supported: file, database, redis.', $driverName),
                    ),
                };

                $factory = new DriverFactory();

                return $factory->make($driverName, $driverConfig);
            },

            SessionManager::class => static function ($c): SessionManager {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new SessionManager(
                    driver: $c->get(SessionDriverInterface::class),
                    dataHandler: new NativeSerializer(),
                    sessionName: $mlc->getString('session.cookie.name', 'ml_session') ?? 'ml_session',
                );
            },

            SessionMiddleware::class => static function ($c): SessionMiddleware {
                /** @var MlcConfig $mlc */
                $mlc = $c->get(MlcConfig::class);

                return new SessionMiddleware(
                    manager: $c->get(SessionManager::class),
                    config: [
                        'enabled'         => $mlc->getBool('session.enabled', true) ?? true,
                        'cookie_name'     => $mlc->getString('session.cookie.name', 'ml_session') ?? 'ml_session',
                        'cookie_lifetime' => $mlc->getInt('session.lifetime', 7200) ?? 7200,
                        'cookie_path'     => $mlc->getString('session.cookie.path', '/') ?? '/',
                        'cookie_domain'   => $mlc->getString('session.cookie.domain', '') ?? '',
                        'cookie_secure'   => $mlc->getBool('session.cookie.secure', true) ?? true,
                        'cookie_httponly'  => $mlc->getBool('session.cookie.httponly', true) ?? true,
                        'cookie_samesite' => $mlc->getString('session.cookie.same_site', 'Lax') ?? 'Lax',
                        'except'          => $mlc->getArray('session.except', []) ?? [],
                    ],
                );
            },

            // Keep the legacy middleware ID so existing pipeline configuration and aliases still resolve.
            VerifyCsrfToken::class => static fn($c): SessionCsrfMiddleware => $c->get(SessionCsrfMiddleware::class),
            SessionCsrfMiddleware::class => static function ($c): SessionCsrfMiddleware {
                /** @var MlcConfig $config */
                $config = $c->get(MlcConfig::class);
                return new SessionCsrfMiddleware(
                    sessionToken: static function (ServerRequestInterface $request): ?string {
                        $session = $request->getAttribute('session');
                        return $session instanceof SessionInterface && $session->isStarted ? $session->token() : null;
                    },
                    origin: self::origin($config->getString('app.url', '') ?? ''),
                    except: $config->getArray('security.csrf.except', []) ?? [],
                    field: $config->getString('security.csrf.token_field', '_csrf') ?? '_csrf',
                    header: $config->getString('security.csrf.header_name', 'X-CSRF-Token') ?? 'X-CSRF-Token',
                );
            },
        ];
    }

    private static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if ($parts === false || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $port = $parts['port'] ?? null;
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . strtolower($parts['host']) . ($port !== null && $port !== $default ? ':' . $port : '');
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Auth\Guard\SessionGuard;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Application;
use MonkeysLegion\Framework\Kernel;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Session\Drivers\FileDriver;
use MonkeysLegion\Session\Middleware\SessionMiddleware;
use MonkeysLegion\Session\SessionManager;
use MonkeysLegion\Testing\WorkerTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class SequentialSessionAuthTest extends WorkerTestCase
{
    private const string LOGIN = '/fixture-login';
    private const string THROW_AFTER_LOGIN = '/fixture-login-then-throw';
    private const string PROBE = '/fixture-probe';

    /** @return iterable<string, array{string, int}> */
    public static function warmups(): iterable
    {
        yield 'successful login' => [self::LOGIN, 200];
        yield 'login followed by an uncaught dispatch exception' => [self::THROW_AFTER_LOGIN, 500];
    }

    #[DataProvider('warmups')]
    public function testGuestMatchesColdKernelAfterAuthenticatedRequest(string $warmup, int $status): void
    {
        $directories = [];
        try {
            $this->assertRequestIsolation(
                boot: function () use (&$directories, $status): RequestHandlerInterface {
                    $dir = sys_get_temp_dir() . '/ml-worker-' . bin2hex(random_bytes(8));
                    self::assertTrue(mkdir($dir, 0700));
                    $directories[] = $dir;

                    return $this->boot($dir, $status);
                },
                first: static fn () => self::request($warmup),
                second: static fn () => self::request(self::PROBE),
                observe: static function (ResponseInterface $response): array {
                    self::assertSame(200, $response->getStatusCode());
                    self::assertSame('guest', (string) $response->getBody());

                    // A guest receives a fresh random session ID; compare the remaining cookie fields.
                    $cookies = $response->getHeader('Set-Cookie');
                    self::assertCount(1, $cookies);
                    self::assertMatchesRegularExpression('/^ml_session=[a-f0-9]{40};/', $cookies[0]);
                    $headers = $response->getHeaders();
                    $headers['Set-Cookie'] = [preg_replace('/^ml_session=[a-f0-9]{40};/', 'ml_session=<id>;', $cookies[0])];

                    return ['status' => $response->getStatusCode(), 'headers' => $headers, 'body' => (string) $response->getBody()];
                },
            );
        } finally {
            foreach ($directories as $dir) {
                foreach (new \FilesystemIterator($dir) as $file) {
                    unlink($file->getPathname());
                }
                rmdir($dir);
            }
        }
    }

    private function boot(string $dir, int $warmupStatus): RequestHandlerInterface
    {
        $session = new SessionManager(new FileDriver($dir));
        $user = $this->createStub(AuthenticatableInterface::class);
        $user->method('getAuthIdentifier')->willReturn(42);
        $guard = new SessionGuard($session, $this->createStub(UserProviderInterface::class));
        $auth = new AuthManager('session')->register('session', $guard);
        $endpoint = $this->createStub(RequestHandlerInterface::class);
        $endpoint->method('handle')->willReturnCallback(static function (ServerRequestInterface $request) use ($guard, $user): ResponseInterface {
            $path = $request->getUri()->getPath();
            if ($path !== self::PROBE) {
                $guard->login($user);
                self::assertSame($user, $guard->user());
                if ($path === self::THROW_AFTER_LOGIN) {
                    throw new WorkerLoginFailure();
                }
            }

            return Response::html((string) ($guard->authenticate($request)?->getAuthIdentifier() ?? 'guest'));
        });
        $kernel = new Kernel(new Container([
            SessionManager::class => $session,
            AuthManager::class => $auth,
            MiddlewareDispatcher::class => new MiddlewareDispatcher([new SessionMiddleware($session)], $endpoint),
        ]), Application::create($dir));
        $worker = $kernel->sequentialHandler();

        $loginCookie = null;
        $adapter = $this->createStub(RequestHandlerInterface::class);
        $adapter->method('handle')->willReturnCallback(static function (ServerRequestInterface $request) use ($worker, $guard, $session, $warmupStatus, &$loginCookie): ResponseInterface {
            try {
                $response = $worker->handle($request);
            } catch (WorkerLoginFailure) {
                // Outside the kernel's reset boundary, so the exception tests the finally path.
                $response = Response::text('Fixture dispatch failed', 500);
            }

            self::assertNull($guard->user());
            self::assertSame('', $session->getId());
            self::assertFalse($session->isStarted());
            if ($request->getUri()->getPath() !== self::PROBE) {
                self::assertSame($warmupStatus, $response->getStatusCode());
                self::assertSame($warmupStatus === 200 ? '42' : 'Fixture dispatch failed', (string) $response->getBody());
                if ($warmupStatus === 200) {
                    $loginCookie = $response->getHeaderLine('Set-Cookie');
                    self::assertNotSame('', $loginCookie);
                }
            } elseif ($loginCookie !== null) {
                self::assertNotSame($loginCookie, $response->getHeaderLine('Set-Cookie'));
            }

            return $response;
        });

        return $adapter;
    }

    private static function request(string $path): ServerRequest
    {
        return new ServerRequest(method: 'GET', uri: new Uri($path), body: Stream::empty());
    }
}

final class WorkerLoginFailure extends \RuntimeException {}

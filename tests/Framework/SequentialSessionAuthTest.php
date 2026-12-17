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
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class SequentialSessionAuthTest extends TestCase
{
    public function testOneKernelDoesNotCarrySessionOrUserIntoNextRequest(): void
    {
        $dir = sys_get_temp_dir() . '/ml-worker-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($dir, 0700));
        try {
            $session = new SessionManager(new FileDriver($dir));
            $user = $this->createStub(AuthenticatableInterface::class);
            $user->method('getAuthIdentifier')->willReturn(42);
            $guard = new SessionGuard($session, $this->createStub(UserProviderInterface::class));
            $auth = new AuthManager('session')->register('session', $guard);
            $endpoint = new readonly class ($guard, $user) implements RequestHandlerInterface {
                public function __construct(private SessionGuard $guard, private AuthenticatableInterface $user) {}
                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    if ($request->getUri()->getPath() === '/fixture-login') {
                        $this->guard->login($this->user);
                    }
                    return Response::html((string) ($this->guard->authenticate($request)?->getAuthIdentifier() ?? 'guest'));
                }
            };
            $kernel = new Kernel(new Container([
                SessionManager::class => $session,
                AuthManager::class => $auth,
                MiddlewareDispatcher::class => new MiddlewareDispatcher([new SessionMiddleware($session)], $endpoint),
            ]), Application::create($dir));
            $worker = $kernel->sequentialHandler();
            $request = static fn (string $path): ServerRequest => new ServerRequest(
                method: 'GET', uri: new Uri($path), body: Stream::empty(),
            );
            $first = $worker->handle($request('/fixture-login'));
            self::assertSame('42', (string) $first->getBody());
            self::assertNull($guard->user());
            self::assertSame('', $session->getId());
            $second = $worker->handle($request('/fixture-probe'));
            self::assertSame('guest', (string) $second->getBody());
            self::assertNotSame($first->getHeaderLine('Set-Cookie'), $second->getHeaderLine('Set-Cookie'));
            self::assertSame('', $session->getId());
        } finally {
            foreach (new \FilesystemIterator($dir) as $file) {
                unlink($file->getPathname());
            }
            rmdir($dir);
        }
    }
}

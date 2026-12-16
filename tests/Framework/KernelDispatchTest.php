<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Application;
use MonkeysLegion\Framework\Kernel;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\MiddlewareDispatcher;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class KernelDispatchTest extends TestCase
{
    public function testExplicitRequestsDoNotResolveTheSapiRequest(): void
    {
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturnCallback(static fn (ServerRequestInterface $r): Response => Response::html($r->getMethod()));
        $container = new Container([
            MiddlewareDispatcher::class => new MiddlewareDispatcher([], $handler),
            ServerRequestInterface::class => static fn (): never => throw new \LogicException('Do not resolve the SAPI request.'),
        ]);
        $kernel = new Kernel($container, Application::create(dirname(__DIR__, 2) . '/tests'));
        foreach (['GET', 'POST'] as $method) {
            $request = $this->createStub(ServerRequestInterface::class);
            $request->method('getMethod')->willReturn($method);
            self::assertSame($method, (string) $kernel->dispatch($request)->getBody());
        }
    }
}

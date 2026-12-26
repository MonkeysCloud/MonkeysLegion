<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\Config\Providers\MiddlewareProvider;
use MonkeysLegion\Config\Providers\RoutingProvider;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Application;
use MonkeysLegion\Framework\Kernel;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;
use MonkeysLegion\Http\Middleware\ErrorHandlerMiddleware;
use MonkeysLegion\Http\Negotiation\ErrorNegotiation;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Router\Router;
use MonkeysLegion\Testing\WorkerTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

final class ProblemDetailsIntegrationTest extends WorkerTestCase
{
    #[DataProvider('requests')]
    public function testExceptionFormatThroughFrameworkPipeline(string $target, string $accept, bool $problem): void
    {
        $container = self::container();
        $router = $container->get(Router::class);
        $fail = static fn (): never => throw new \RuntimeException('private exception text', 422);
        foreach (['/api', '/api/widgets', '/apiary', '/web'] as $path) {
            $router->get($path, $fail);
        }
        $router->group()->prefix('/v3')->middleware('api')->get('/widgets', $fail);
        $kernel = new Kernel($container, Application::create(__DIR__));
        $response = $kernel->dispatch(self::request($target, $accept));

        self::assertSame(422, $response->getStatusCode());
        self::assertSame('Accept', $response->getHeaderLine('Vary'));
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
        if ($problem) {
            self::assertProblem($response, 422);
        } else {
            self::assertStringStartsWith('text/html', $response->getHeaderLine('Content-Type'));
        }
    }

    public static function requests(): iterable
    {
        yield 'API root with query' => ['/api?token=private', 'text/html', true];
        yield 'conventional API' => ['/api/widgets', '*/*', true];
        yield 'explicit API group outside prefix' => ['/v3/widgets', 'text/html', true];
        yield 'JSON alias' => ['/web', 'application/json', true];
        yield 'problem JSON preferred' => ['/web', 'text/html;q=0.1, Application/Problem+Json', true];
        yield 'explicit HTML tie' => ['/web', 'text/html, application/json', false];
        yield 'JSON refused' => ['/web', 'application/json;q=0, */*', false];
        yield 'problem type refusal overrides alias' => ['/web', 'application/problem+json;q=0, application/json', false];
        yield 'wildcard only' => ['/web', '*/*', false];
        yield 'not an API path segment' => ['/apiary', 'text/html', false];
        yield 'query cannot mark request' => ['/web?next=/api&monkeyslegion.http.api=true', '', false];
    }

    public function testApiGroupMarksBeforeCustomRouteMiddlewareAndDoesNotAffectNextRequest(): void
    {
        $failure = new class () implements MiddlewareInterface {
            public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
            {
                $marked = $request->getAttribute(ErrorNegotiation::API_REQUEST_ATTRIBUTE) === true;
                throw new \RuntimeException('private route middleware error', $marked ? 409 : 418);
            }
        };
        $this->assertRequestIsolation(
            boot: function () use ($failure): RequestHandlerInterface {
                $container = self::container(['route-failure'], ['route-failure' => clone $failure], debug: false);
                $router = $container->get(Router::class);
                $router->group()->prefix('/v3')->middleware('api')->get('/widgets', static fn () => Response::text('Unreachable'));
                $router->get('/web', static fn (): never => throw new \RuntimeException('private web error', 503));
                $kernel = new Kernel($container, Application::create(__DIR__));

                $handler = $this->createStub(RequestHandlerInterface::class);
                $handler->method('handle')->willReturnCallback(static function (ServerRequestInterface $request) use ($kernel): ResponseInterface {
                    $response = $kernel->dispatch($request);
                    self::assertNull($request->getAttribute(ErrorNegotiation::API_REQUEST_ATTRIBUTE));
                    if ($request->getUri()->getPath() === '/v3/widgets') {
                        self::assertProblem($response, 409);
                    }

                    return $response;
                });

                return $handler;
            },
            first: static fn () => self::request('/v3/widgets', 'text/html'),
            second: static fn () => self::request('/web', 'text/html'),
            observe: static function (ResponseInterface $web): array {
                self::assertSame(503, $web->getStatusCode());
                self::assertStringStartsWith('text/html', $web->getHeaderLine('Content-Type'));

                return ['status' => $web->getStatusCode(), 'headers' => $web->getHeaders(), 'body' => (string) $web->getBody()];
            },
        );
    }

    public function testConventionalApiPathIsMarkedBeforeGlobalMiddlewareThrows(): void
    {
        $failure = new class () implements MiddlewareInterface {
            public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
            {
                throw new \RuntimeException('private global middleware error', 503);
            }
        };
        $container = self::container([], [self::class => $failure], [self::class]);
        $kernel = new Kernel($container, Application::create(__DIR__));
        self::assertProblem($kernel->dispatch(self::request('/api/widgets', 'text/html')), 503);
    }

    public function testReturnedResponsesAreNotRewritten(): void
    {
        $container = self::container();
        $router = $container->get(Router::class);
        $router->group()->prefix('/api')->middleware('api')->group(static function (Router $router): void {
            $router->get('/widgets', static fn () => Response::json(['data' => ['widget']]));
            $router->get('/custom', static fn () => Response::text('intentional error', 409));
        });
        $kernel = new Kernel($container, Application::create(__DIR__));
        $success = $kernel->dispatch(self::request('/api/widgets', 'application/problem+json'));
        self::assertSame(200, $success->getStatusCode());
        self::assertSame('application/json', $success->getHeaderLine('Content-Type'));
        self::assertSame('{"data":["widget"]}', (string) $success->getBody());
        $custom = $kernel->dispatch(self::request('/api/custom', 'application/problem+json'));
        self::assertSame(409, $custom->getStatusCode());
        self::assertSame('intentional error', (string) $custom->getBody());
    }

    private static function request(string $target, string $accept): ServerRequest
    {
        return new ServerRequest('GET', new Uri($target), Stream::empty(), [
            'Accept' => $accept,
            'Content-Type' => 'application/json',
            'X-Requested-With' => 'XMLHttpRequest',
            ErrorNegotiation::API_REQUEST_ATTRIBUTE => 'true',
        ]);
    }

    private static function container(array $api = [], array $bindings = [], array $global = [], bool $debug = true): Container
    {
        return new Container([
            ...(new MiddlewareProvider())->getDefinitions(),
            ...(new RoutingProvider())->getDefinitions(),
            Config::class => new Config([
                'app' => ['debug' => $debug],
                'middleware' => ['global' => [ErrorHandlerMiddleware::class, ...$global]],
                'routing' => $api === [] ? [] : ['middleware_groups' => ['api' => $api]],
            ]),
            LoggerInterface::class => new NullLogger(),
            ...$bindings,
        ]);
    }

    private static function assertProblem(ResponseInterface $response, int $status): void
    {
        self::assertSame($status, $response->getStatusCode());
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        $problem = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame(['type', 'title', 'status', 'detail'], array_keys($problem));
        self::assertSame('about:blank', $problem['type']);
        self::assertSame($status, $problem['status']);
        self::assertSame('An unexpected error occurred.', $problem['detail']);
    }
}

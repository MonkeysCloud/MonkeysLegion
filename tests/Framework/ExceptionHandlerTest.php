<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Application;
use MonkeysLegion\Framework\ExceptionHandler;
use MonkeysLegion\Framework\Kernel;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Http\Negotiation\ErrorNegotiation;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;

#[BackupGlobals(true)]
final class ExceptionHandlerTest extends TestCase
{
    #[DataProvider('statuses')]
    public function testProblemStatusAndSafeBody(int $code, int $expected, string $title): void
    {
        $_ENV['APP_DEBUG'] = 'true';
        $handler = new ExceptionHandler(new Container(), Application::create(__DIR__));
        $error = new class ('private message' . "\xff", $code) extends \RuntimeException {
            public function getStatusCode(): int
            {
                return $this->getCode();
            }
        };
        $request = self::request('/web?secret=token', 'application/problem+json');
        $response = $handler->render($error, $request);

        self::assertSame($expected, $response->getStatusCode());
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('Accept', $response->getHeaderLine('Vary'));
        self::assertSame([
            'type' => 'about:blank',
            'title' => $title,
            'status' => $expected,
            'detail' => 'An unexpected error occurred.',
        ], self::decode((string) $response->getBody()));
    }

    public static function statuses(): iterable
    {
        yield 'client error' => [404, 404, 'Not Found'];
        yield 'server error' => [503, 503, 'Service Unavailable'];
        yield 'unknown error status' => [499, 499, 'HTTP Error'];
        yield 'not an error status' => [200, 500, 'Internal Server Error'];
        yield 'outside HTTP range' => [600, 500, 'Internal Server Error'];
    }

    public function testHtmlRemainsEscapedInDebugAndGenericInProduction(): void
    {
        $error = new \RuntimeException('<b>private message</b>');
        $request = self::request('/apiary', 'text/html, application/json;q=0.1')
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('X-Requested-With', 'XMLHttpRequest');

        foreach ([false, true] as $debug) {
            $_ENV['APP_DEBUG'] = $debug ? 'true' : 'false';
            $response = new ExceptionHandler(new Container(), Application::create(__DIR__))->render($error, $request);
            $body = (string) $response->getBody();
            self::assertStringStartsWith('text/html', $response->getHeaderLine('Content-Type'));
            self::assertStringNotContainsString('<b>private message</b>', $body);
            self::assertStringContainsString($debug ? '&lt;b&gt;private message&lt;/b&gt;' : 'An unexpected error occurred.', $body);
            if (!$debug) {
                self::assertStringNotContainsString('private message', $body);
            }
        }
    }

    public function testKernelFallbackUsesExplicitRequestAndLogsOnce(): void
    {
        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        $_SERVER['REQUEST_URI'] = '/web';
        $request = self::request('/v3/widgets', 'text/html')->withAttribute(ErrorNegotiation::API_REQUEST_ATTRIBUTE, true);
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willThrowException(new \RuntimeException('private message', 409));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('error')->with('private message');
        $container = new Container([
            ServerRequestInterface::class => $request,
            MiddlewareDispatcher::class => new MiddlewareDispatcher([], $handler),
            LoggerInterface::class => $logger,
        ]);

        $body = $this->captureKernelOutput($container);
        self::assertSame(409, self::decode($body)['status']);
        self::assertStringNotContainsString('private message', $body);
    }

    public function testFallbackUsesSapiPathWhenRequestCreationFails(): void
    {
        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        $_SERVER['REQUEST_URI'] = '/api?secret=token';
        $container = new Container([
            ServerRequestInterface::class => static fn (): never => throw new \RuntimeException('request creation failed'),
            LoggerInterface::class => new \Psr\Log\NullLogger(),
        ]);

        $body = $this->captureKernelOutput($container);
        self::assertSame(500, self::decode($body)['status']);
        self::assertStringNotContainsString('token', $body);
    }

    private static function request(string $target, string $accept): ServerRequest
    {
        return new ServerRequest('GET', new Uri($target), Stream::empty(), ['Accept' => $accept]);
    }

    private function captureKernelOutput(Container $container): string
    {
        ob_start();
        try {
            new Kernel($container, Application::create(__DIR__))->handle();
            return (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }
    }

    private static function decode(string $body): array
    {
        return json_decode($body, true, flags: JSON_THROW_ON_ERROR);
    }
}

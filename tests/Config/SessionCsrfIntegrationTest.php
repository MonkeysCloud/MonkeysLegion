<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\Providers\SessionProvider;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Session\Drivers\FileDriver;
use MonkeysLegion\Session\Middleware\SessionMiddleware;
use MonkeysLegion\Session\Middleware\VerifyCsrfToken;
use MonkeysLegion\Session\SessionManager;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class SessionCsrfIntegrationTest extends TestCase
{
    public function testSessionTokenPersistsAcrossRequestsAndProviderRejectsInvalidSubmissions(): void
    {
        $dir = sys_get_temp_dir() . '/ml-session-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($dir, 0700));
        try {
            $defs = new SessionProvider()->getDefinitions();
            $config = $this->createStub(ContainerInterface::class);
            $config->method('get')->willReturn(new Config([
                'app' => ['url' => 'https://example.test:443/base'],
                'security' => ['csrf' => ['except' => ['/callback']]],
            ]));
            $csrf = $defs[\MonkeysLegion\Http\Middleware\SessionCsrfMiddleware::class]($config);
            $alias = $this->createStub(ContainerInterface::class);
            $alias->method('get')->willReturn($csrf);
            self::assertSame($csrf, $defs[VerifyCsrfToken::class]($alias));
            $handler = new class () implements RequestHandlerInterface {
                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    $session = $request->getAttribute('session');
                    return Response::html($session instanceof SessionManager ? $session->token() : '');
                }
            };
            $inner = new class ($csrf, $handler) implements RequestHandlerInterface {
                public function __construct(private \Psr\Http\Server\MiddlewareInterface $csrf, private RequestHandlerInterface $handler) {}
                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->csrf->process($request, $this->handler);
                }
            };
            $send = static function (ServerRequestInterface $request) use ($dir, $inner): ResponseInterface {
                return new SessionMiddleware(new SessionManager(new FileDriver($dir)))->process($request, $inner);
            };
            $request = new ServerRequest(method: 'GET', uri: new Uri('https://example.test/form'), body: Stream::empty());
            $form = $send($request);
            $token = (string) $form->getBody();
            self::assertNotSame('', $token);
            self::assertSame('private, no-store', $form->getHeaderLine('Cache-Control'));
            self::assertSame(1, preg_match('/^ml_session=([a-f0-9]{40});/i', $form->getHeaderLine('Set-Cookie'), $match));
            $submit = $request->withMethod('POST')->withCookieParams(['ml_session' => $match[1]])
                ->withHeader('Origin', 'https://example.test');
            self::assertSame(200, $send($submit->withParsedBody(['_csrf' => $token]))->getStatusCode());
            $denied = $send($submit);
            self::assertSame(419, $denied->getStatusCode());
            self::assertSame('application/problem+json', $denied->getHeaderLine('Content-Type'));
            self::assertSame(419, $send($submit->withHeader('Sec-Fetch-Site', 'cross-site')->withHeader('X-CSRF-Token', $token))->getStatusCode());
            self::assertSame(200, $send($submit->withUri(new Uri('https://example.test/callback')))->getStatusCode());
            self::assertSame(419, $send($submit->withUri(new Uri('https://example.test/callback-other')))->getStatusCode());
        } finally {
            foreach (new \FilesystemIterator($dir) as $entry) {
                unlink($entry->getPathname());
            }
            rmdir($dir);
        }
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\Providers\MiddlewareProvider;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Middleware\CspMiddleware;
use MonkeysLegion\Mlc\Config;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class CspProviderTest extends TestCase
{
    public static function environments(): array
    {
        return [['production', 'Content-Security-Policy'], ['local', 'Content-Security-Policy-Report-Only']];
    }

    #[DataProvider('environments')]
    public function testLegacyNonceSyntaxAndEnvironmentDefault(string $environment, string $header): void
    {
        $config = new Config(['app' => ['env' => $environment], 'security' => ['csp' => [
            'report_only' => true,
            'directives' => ['style_src' => "'self' {nonce}"],
        ]]]);
        $container = $this->createStub(ContainerInterface::class);
        $container->method('get')->willReturn($config);
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('withAttribute')->willReturnSelf();
        $handler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return Response::html('ok');
            }
        };
        $definitions = (new MiddlewareProvider())->getDefinitions();
        $response = $definitions[CspMiddleware::class]($container)->process($request, $handler);
        self::assertMatchesRegularExpression("/^style-src 'self' 'nonce-[a-f0-9]{64}'$/", $response->getHeaderLine($header));
    }
}

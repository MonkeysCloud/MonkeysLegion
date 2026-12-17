<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\Contracts\ResetInterface;
use MonkeysLegion\Framework\Runtime\ResetFailure;
use MonkeysLegion\Framework\Runtime\ResettingRequestHandler;
use MonkeysLegion\Http\Message\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class ResettingRequestHandlerTest extends TestCase
{
    public function testClearsStateBetweenSequentialRequests(): void
    {
        $state = new class implements ResetInterface {
            public string $locale = '';
            public int $resets = 0;

            public function reset(): void
            {
                $this->locale = '';
                $this->resets++;
            }
        };
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturnCallback(static function (ServerRequestInterface $request) use ($state): Response {
            if ($state->locale === '') {
                $state->locale = $request->getHeaderLine('Accept-Language');
            }
            return Response::html($state->locale);
        });
        $worker = new ResettingRequestHandler($handler, [$state, $state]);

        foreach (['en', 'es'] as $locale) {
            $request = $this->createStub(ServerRequestInterface::class);
            $request->method('getHeaderLine')->willReturn($locale);
            self::assertSame($locale, (string) $worker->handle($request)->getBody());
        }
        self::assertSame(2, $state->resets);
        self::assertSame('', $state->locale);
    }

    public function testCleanupFailureDoesNotSkipOtherResetsAndRetiresWorker(): void
    {
        $requestError = new \RuntimeException('request error');
        $cleanupError = new \RuntimeException('cleanup error');
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->willThrowException($requestError);
        $order = [];
        $first = $this->createMock(ResetInterface::class);
        $first->expects(self::once())->method('reset')->willReturnCallback(static function () use (&$order): void {
            $order[] = 'first';
        });
        $second = $this->createMock(ResetInterface::class);
        $second->expects(self::once())->method('reset')->willReturnCallback(static function () use (&$order, $cleanupError): never {
            $order[] = 'second';
            throw $cleanupError;
        });
        $worker = new ResettingRequestHandler($handler, [$first, $second]);
        $request = $this->createStub(ServerRequestInterface::class);

        try {
            $worker->handle($request);
            self::fail('Failed cleanup must prevent reuse.');
        } catch (ResetFailure $failure) {
            self::assertSame($requestError, $failure->getPrevious());
            self::assertSame([$cleanupError], $failure->cleanupErrors);
            self::assertSame(['second', 'first'], $order);
        }
        $this->expectException(\LogicException::class);
        $worker->handle($request);
    }

    public function testRequestExceptionIsPreservedWhenCleanupSucceeds(): void
    {
        $handler = $this->createStub(RequestHandlerInterface::class);
        $error = new \DomainException('request error');
        $handler->method('handle')->willThrowException($error);
        $service = $this->createMock(ResetInterface::class);
        $service->expects(self::once())->method('reset');
        $worker = new ResettingRequestHandler($handler, [$service]);
        $this->expectExceptionObject($error);
        $worker->handle($this->createStub(ServerRequestInterface::class));
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\DI\Container;
use MonkeysLegion\DI\RequestScope;
use MonkeysLegion\Framework\Runtime\ResetFailure;
use MonkeysLegion\Framework\Runtime\ResettingRequestHandler;
use MonkeysLegion\Framework\Runtime\ScopedRequestHandler;
use MonkeysLegion\Framework\Runtime\TransactionGuard;
use MonkeysLegion\Http\Message\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class WorkerScopeAndTransactionTest extends TestCase
{
    public function testFreshScopeCarriesOnlyTheCurrentRequestEvenAfterFailure(): void
    {
        $root = new Container();
        $root->scoped(ServerRequestInterface::class);
        $root->scoped('locale', static fn (RequestScope $scope): string => $scope->get(ServerRequestInterface::class)->getHeaderLine('Accept-Language'));
        $worker = new ScopedRequestHandler($root, function (RequestScope $scope): RequestHandlerInterface {
            $handler = $this->createStub(RequestHandlerInterface::class);
            $handler->method('handle')->willReturnCallback(static function () use ($scope): Response {
                $locale = $scope->get('locale');
                if ($locale === 'fr') {
                    throw new \RuntimeException('Fixture failure');
                }
                return Response::html($locale);
            });
            return $handler;
        });

        foreach (['en', 'fr', 'es'] as $locale) {
            $request = $this->createStub(ServerRequestInterface::class);
            $request->method('getHeaderLine')->willReturn($locale);
            try {
                $response = $worker->handle($request);
                self::assertNotSame('fr', $locale);
                self::assertSame($locale, (string) $response->getBody());
            } catch (\RuntimeException $error) {
                self::assertSame('fr', $locale);
                self::assertSame('Fixture failure', $error->getMessage());
            }
        }
    }

    public function testUnfinishedTransactionIsRolledBackAndWorkerRetired(): void
    {
        if (!in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('PDO SQLite is required.');
        }
        $pdo = new \PDO('sqlite::memory:');
        $pdo->exec('CREATE TABLE example (id INTEGER)');
        $guard = new TransactionGuard();
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->willReturnCallback(static function () use ($pdo, $guard): Response {
            $guard->enlist($pdo);
            $pdo->beginTransaction();
            $pdo->exec('INSERT INTO example VALUES (1)');
            return Response::noContent();
        });
        $worker = new ResettingRequestHandler($handler, [$guard]);
        $request = $this->createStub(ServerRequestInterface::class);
        try {
            $worker->handle($request);
            self::fail('An unfinished transaction must retire the worker.');
        } catch (ResetFailure) {
            self::assertFalse($pdo->inTransaction());
            self::assertSame(0, (int) $pdo->query('SELECT COUNT(*) FROM example')->fetchColumn());
        }
        $this->expectException(\LogicException::class);
        $worker->handle($request);
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Framework;

use MonkeysLegion\Framework\Application;
use PHPUnit\Framework\TestCase;

final class WorkerApplicationTest extends TestCase
{
    public function testNormalApplicationDoesNotExposeWorkerHandler(): void
    {
        $this->expectException(\LogicException::class);
        Application::create(__DIR__)->workerHandler();
    }

    public function testWorkerCannotFallBackToStandardSapiRunner(): void
    {
        $this->expectException(\LogicException::class);
        Application::createWorker(__DIR__)->run();
    }
}

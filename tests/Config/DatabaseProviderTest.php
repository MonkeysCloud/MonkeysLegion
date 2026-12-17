<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\Providers\DatabaseProvider;
use MonkeysLegion\Database\Contracts\ConnectionManagerInterface;
use MonkeysLegion\Mlc\Config;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

final class DatabaseProviderTest extends TestCase
{
    public function testConfiguredDefaultDoesNotDependOnConnectionOrder(): void
    {
        $container = $this->createStub(ContainerInterface::class);
        $container->method('get')->with(Config::class)->willReturn(new Config(['database' => [
            'default' => 'sqlite',
            'connections' => [
                'mysql' => ['driver' => 'mysql', 'host' => '127.0.0.1', 'database' => 'unused'],
                'sqlite' => ['driver' => 'sqlite', 'dsn' => ['memory' => true]],
            ],
        ]]));
        $definitions = (new DatabaseProvider())->getDefinitions();
        $manager = $definitions[ConnectionManagerInterface::class]($container);
        self::assertSame('sqlite', $manager->getDefaultConnectionName());
    }
}

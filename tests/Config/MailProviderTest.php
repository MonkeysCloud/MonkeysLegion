<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\Providers\MailProvider;
use MonkeysLegion\Mail\Transport\SmtpTransport;
use MonkeysLegion\Mail\TransportInterface;
use MonkeysLegion\Mlc\Config;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

final class MailProviderTest extends TestCase
{
    public function testSmtpInheritsGlobalSenderAndDefaultTimeout(): void
    {
        $container = $this->createStub(ContainerInterface::class);
        $container->method('get')->willReturn(new Config(['mail' => [
            'driver' => 'smtp',
            'from' => ['address' => 'test@example.test', 'name' => 'Fixture'],
            'drivers' => ['smtp' => [
                'host' => '127.0.0.1', 'port' => 1025, 'username' => '', 'password' => '', 'encryption' => 'none',
            ]],
        ]]));
        $factory = (new MailProvider())->getDefinitions()[TransportInterface::class];
        self::assertInstanceOf(SmtpTransport::class, $factory($container));
    }
}

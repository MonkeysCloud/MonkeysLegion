<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config\Providers;

use MonkeysLegion\Config\Providers\MailProvider;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Mail\Mailer;
use MonkeysLegion\Mail\Message;
use MonkeysLegion\Mail\RateLimiter\RateLimiter;
use MonkeysLegion\Mail\TransportInterface;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Queue\Contracts\QueueDispatcherInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MailProviderTest extends TestCase
{
    #[DataProvider('senderConfigurations')]
    public function testMailerUsesTheConfiguredSmtpSender(array $smtp, string $expected): void
    {
        $transport = $this->createMock(TransportInterface::class);
        $transport->expects(self::once())->method('send')->with(
            self::callback(static fn (Message $message): bool => $message->getFrom() === $expected),
        );

        $key = 'mail-provider-' . bin2hex(random_bytes(8));
        $directory = sys_get_temp_dir() . '/' . $key;
        self::assertTrue(mkdir($directory));
        try {
            $container = new Container([
                ...(new MailProvider())->getDefinitions(),
                Config::class => new Config(['mail' => [
                    'driver' => 'smtp',
                    'from' => ['address' => 'default@example.test', 'name' => 'Default Sender'],
                    'drivers' => ['smtp' => $smtp],
                ]]),
                TransportInterface::class => $transport,
                RateLimiter::class => new RateLimiter($key, 10, 60, $directory),
                QueueDispatcherInterface::class => $this->createStub(QueueDispatcherInterface::class),
            ]);
            $container->get(Mailer::class)->send('recipient@example.test', 'Test', 'Example');
        } finally {
            foreach (glob($directory . '/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($directory);
        }
    }

    public static function senderConfigurations(): iterable
    {
        yield 'inherit the default sender' => [['host' => 'mailpit'], 'Default Sender <default@example.test>'];
        yield 'preserve the SMTP override' => [
            ['host' => 'mailpit', 'from' => ['address' => 'smtp@example.test']],
            'smtp@example.test',
        ];
    }
}

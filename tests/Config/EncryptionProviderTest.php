<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\AppConfig;
use MonkeysLegion\Config\Providers\EncryptionProvider;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\KeyRing;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

final class EncryptionProviderTest extends TestCase
{
    private array $originalEnv;

    protected function setUp(): void
    {
        $this->originalEnv = $_ENV;
    }

    protected function tearDown(): void
    {
        $_ENV = $this->originalEnv;
    }

    public function testRotationReadsPreviousCiphertextAndWritesWithTheActiveKey(): void
    {
        $defs = (new EncryptionProvider())->getDefinitions();
        $fixture = $this->createStub(ContainerInterface::class);
        $old = 'base64:' . base64_encode(random_bytes(32));
        $active = 'base64:' . base64_encode(random_bytes(32));
        $_ENV['APP_KEY'] = $old;
        $_ENV['APP_PREVIOUS_KEYS'] = '';
        $previousRing = $defs[KeyRing::class]($fixture);
        $previousEncrypter = new Encrypter($previousRing->forCipher('encrypt'));
        $stored = $previousEncrypter->encryptString('inventory');

        $_ENV['APP_KEY'] = $active;
        $_ENV['APP_PREVIOUS_KEYS'] = $old;
        $ring = $defs[KeyRing::class]($fixture);
        $container = $this->createMock(ContainerInterface::class);
        $container->expects(self::once())->method('get')->with(KeyRing::class)->willReturn($ring);
        $encrypter = $defs[Encrypter::class]($container);

        self::assertSame('inventory', $encrypter->decryptString($stored));
        self::assertSame('updated', (new Encrypter(KeyRing::fromBase64($active)->forCipher('encrypt')))
            ->decryptString($encrypter->encryptString('updated')));
        self::assertArrayHasKey(KeyRing::class, (new AppConfig())('cli'));
        self::assertArrayHasKey(Encrypter::class, (new AppConfig())('http'));
    }

    public function testRejectsEmptyEntriesInConfiguredPreviousKeys(): void
    {
        $_ENV['APP_KEY'] = 'base64:' . base64_encode(random_bytes(32));
        $_ENV['APP_PREVIOUS_KEYS'] = ',';
        $this->expectException(\InvalidArgumentException::class);
        (new EncryptionProvider())->getDefinitions()[KeyRing::class]($this->createStub(ContainerInterface::class));
    }
}

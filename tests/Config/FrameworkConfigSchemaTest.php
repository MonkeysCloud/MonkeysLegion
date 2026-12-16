<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use MonkeysLegion\Config\FrameworkConfigSchema;
use PHPUnit\Framework\TestCase;

final class FrameworkConfigSchemaTest extends TestCase
{
    public function testOwnsCorsKeysWithoutRejectingOtherPackages(): void
    {
        $schema = FrameworkConfigSchema::create(true);
        self::assertSame([], $schema->validate([
            'cors' => ['allow_origin' => [], 'allow_credentials' => false],
            'security' => ['trusted_proxy_header' => 'none', 'headers' => ['preset' => 'api']],
            'application' => ['custom_field' => 'value'],
        ]));
        self::assertCount(2, $schema->validate([
            'cors' => ['max_age' => -1, 'unknown_setting' => true],
        ]));
    }
}

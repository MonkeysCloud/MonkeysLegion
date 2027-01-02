<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config\Providers;

use MonkeysLegion\Config\AppConfig;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Serializer\Contracts\SerializerInterface;
use MonkeysLegion\Serializer\Serializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SerializerProviderTest extends TestCase
{
    #[DataProvider('contexts')]
    public function testCsvUsesConfiguredOptionsInBothContexts(string $context): void
    {
        $container = new Container([
            ...((new AppConfig())($context)),
            Config::class => new Config(['serializer' => ['csv' => [
                'delimiter' => ';',
                'bom' => true,
                'escape_formulas' => true,
            ]]]),
        ]);
        $serializer = $container->get(Serializer::class);
        self::assertSame($serializer, $container->get(SerializerInterface::class));
        $csv = $serializer->toCsv([new CsvRecord(1, '=1+1')]);
        self::assertStringStartsWith("\xEF\xBB\xBFid;label", $csv);
        self::assertSame("'=1+1", $serializer->fromCsv($csv, CsvRecord::class)[0]->label);
    }

    public static function contexts(): iterable
    {
        yield ['http'];
        yield ['cli'];
    }
}

final readonly class CsvRecord
{
    public function __construct(public int $id, public string $label) {}
}

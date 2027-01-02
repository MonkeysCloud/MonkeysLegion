<?php

declare(strict_types=1);

namespace MonkeysLegion\Config\Providers;

use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Serializer\Contracts\SerializerInterface;
use MonkeysLegion\Serializer\Provider\SerializerProvider as SerializerFactory;
use MonkeysLegion\Serializer\Serializer;
use Psr\Container\ContainerInterface;

final class SerializerProvider extends AbstractServiceProvider
{
    public function getDefinitions(): array
    {
        return [
            Serializer::class => static function (ContainerInterface $container): Serializer {
                /** @var Config $config */
                $config = $container->get(Config::class);

                return SerializerFactory::register($config->getArray('serializer', []) ?? []);
            },
            SerializerInterface::class => static fn (ContainerInterface $container) => $container->get(Serializer::class),
        ];
    }
}

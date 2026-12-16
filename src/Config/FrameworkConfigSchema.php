<?php

declare(strict_types=1);

namespace MonkeysLegion\Config;

use MonkeysLegion\Mlc\Schema\ConfigSchema;
use MonkeysLegion\Mlc\Schema\Field;

/** Built-in schema for security settings owned by framework providers. */
final class FrameworkConfigSchema
{
    public static function create(bool $strict): ConfigSchema
    {
        return new ConfigSchema([
            'cors' => Field::object([
                'allow_origin' => Field::listOf(Field::string()),
                'allow_methods' => Field::listOf(Field::string()),
                'allow_headers' => Field::listOf(Field::string()),
                'expose_headers' => Field::listOf(Field::string()),
                'allow_credentials' => Field::boolean(),
                'max_age' => Field::integer(min: 0),
            ], strict: $strict),
            'security' => Field::object([
                'trusted_proxies' => Field::listOf(Field::string()),
                'trusted_proxy_header' => Field::string(['none', 'x-forwarded-for']),
                'csrf' => Field::object([
                    'except' => Field::listOf(Field::string()),
                    'token_field' => Field::string(),
                    'header_name' => Field::string(),
                ], strict: $strict),
            ], strict: false),
        ]);
    }
}

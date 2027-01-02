<?php

declare(strict_types=1);

namespace MonkeysLegion\Config;

use MonkeysLegion\Mlc\Schema\ConfigSchema;
use MonkeysLegion\Mlc\Schema\Field;

/** Schema for the resolved, merged stock skeleton MLC configuration. */
final class FrameworkConfigSchema
{
    public static function create(bool $strict): ConfigSchema
    {
        $text = Field::string();
        $optionalText = $text->nullable();
        $flag = Field::boolean();
        $strings = Field::listOf($text);
        $count = Field::integer(min: 0);
        $positive = Field::integer(min: 1);
        $port = Field::integer(min: 1, max: 65535);
        $duration = Field::number(min: 0);
        $fraction = Field::number(min: 0, max: 1);

        // Fixed objects reject unknown keys in strict mode. Named registries allow
        // new names, but their stock entries still validate as fixed objects.
        /** @param array<string, Field> $fields */
        $object = static fn (array $fields): Field => Field::object($fields, strict: $strict);
        /** @param array<string, Field> $known */
        $map = static fn (array $known = []): Field => Field::object($known, strict: false);

        $redis = [
            'host' => $text,
            'port' => $port,
            'username' => $optionalText,
            'password' => $optionalText,
            'database' => $count,
            'timeout' => $duration,
            'prefix' => $text,
        ];
        $connection = $object([
            'driver' => $text,
            'host' => $text,
            'port' => $port,
            'database' => $text,
            'username' => $optionalText,
            'password' => $optionalText,
            'charset' => $text,
            'schema' => $text,
            'collation' => $text,
            'prefix' => $text,
            'strict' => $flag,
            'timezone' => $text,
            'pool' => $object(['min' => $count, 'max' => $positive]),
            'dsn' => $map(),
            'read' => $map(),
            'options' => $map(['errmode' => $text, 'default_fetch_mode' => $text]),
        ]);
        $oauth = [
            'enabled' => $flag,
            'client_id' => $text,
            'client_secret' => $text,
            'redirect_uri' => $text,
            'scopes' => $strings,
        ];
        $aiProvider = $object([
            'api_key' => $optionalText,
            'model' => $text,
            'base_url' => $text,
            'timeout' => $duration,
        ]);
        $fileChannel = $object([
            'driver' => $text,
            'path' => $text,
            'daily' => $flag,
            'date_format' => $text,
            'level' => $text,
            'format' => $text,
        ]);
        $smtp = $object([
            'host' => $text,
            'port' => $port,
            'username' => $optionalText,
            'password' => $optionalText,
            'encryption' => $optionalText,
            'timeout' => $duration,
        ]);
        $sendmail = $object(['path' => $text]);
        $disk = [
            'driver' => $text,
            'public_base_url' => $text,
            'url' => $text,
            'visibility' => $text,
        ];
        $cloudDisk = [...$disk, 'bucket' => $text, 'prefix' => $text];

        // Keep the root open for application and separately installed package config.
        // Do not require settings here: partial configs and environment-specific
        // deployments need not provide every stock key. Readiness is separate.
        return new ConfigSchema([
            'ai' => $object([
                'default_provider' => $text,
                'providers' => $map([
                    'anthropic' => $aiProvider,
                    'openai' => $aiProvider,
                    'google' => $aiProvider,
                    'vertex' => $object([
                        'api_key' => $optionalText,
                        'model' => $text,
                        'project' => $text,
                        'location' => $text,
                        'timeout' => $duration,
                    ]),
                    'ollama' => $aiProvider,
                    'deepseek' => $aiProvider,
                    'groq' => $aiProvider,
                    'mistral' => $aiProvider,
                    'xai' => $aiProvider,
                    'cohere' => $aiProvider,
                ]),
                'cost' => $object(['tracking_enabled' => $flag, 'max_budget' => $duration]),
                'rate_limit' => $object([
                    'enabled' => $flag,
                    'max_requests' => $positive,
                    'window_seconds' => $positive,
                ]),
                'guards' => $object([
                    'input' => $object([
                        'pii_detection' => $flag,
                        'injection_detection' => $flag,
                        'toxicity_detection' => $flag,
                    ]),
                    'output' => $object(['pii_detection' => $flag]),
                ]),
                'cache' => $object(['enabled' => $flag, 'ttl' => $count, 'prefix' => $text]),
                'retry' => $object(['max_retries' => $count, 'base_delay' => $duration, 'max_delay' => $duration]),
                'router' => $object([
                    'strategy' => $text,
                    'tiers' => $map(['fast' => $strings, 'balanced' => $strings, 'power' => $strings]),
                ]),
                'memory' => $object(['default' => $text, 'max_tokens' => $positive, 'max_messages' => $positive]),
            ]),
            'apex' => $object([
                'enabled' => $flag,
                'path' => $text,
                'auth' => $object(['username' => $text, 'password' => $optionalText]),
                'api_key' => $optionalText,
                'base_url' => $text,
                'provider' => $text,
                'timeout' => $duration,
                'retries' => $count,
                'model' => $text,
            ]),
            'app' => $object([
                'name' => $text,
                'env' => $text,
                'debug' => $flag,
                'url' => $text,
                'key' => $optionalText,
                'timezone' => $text,
                'version' => $text,
                'locale' => $text,
            ]),
            'auth' => $object([
                'jwt_secret' => $optionalText,
                'access_ttl' => $positive,
                'refresh_ttl' => $positive,
                'public_paths' => $strings,
                'jwt_leeway' => $count,
                'nbf_skew' => $count,
                'issuer' => $optionalText,
                'audience' => $optionalText,
                'default_guard' => $text,
                'password' => $object(['algorithm' => $text, 'cost' => $positive]),
                'users' => $object(['table' => $text, 'model' => $text, 'password_column' => Field::string(['password', 'password_hash'])]),
                'rate_limit' => $object([
                    'enabled' => $flag,
                    'max_attempts' => $positive,
                    'lockout_seconds' => $positive,
                    'driver' => $text,
                ]),
                'state' => $object(['driver' => $text, 'prefix' => $text]),
                'token_storage' => $object(['driver' => $text, 'prefix' => $text]),
                'two_factor' => $object(['enabled' => $flag, 'issuer' => $text, 'backup_codes' => $count]),
            ]),
            'oauth' => $map(['google' => $object($oauth), 'github' => $object($oauth)]),
            'rbac' => $object(['roles' => $map()]),
            'cache' => $object([
                'default' => $text,
                'enabled' => $flag,
                'prefix' => $text,
                'stores' => $map([
                    'file' => $object(['driver' => $text, 'directory' => $text, 'path' => $text]),
                    'redis' => $object([...$redis, 'driver' => $text, 'connection' => $text]),
                    'memcached' => $object(['driver' => $text]),
                ]),
                'views' => $object(['enabled' => $flag, 'path' => $text]),
            ]),
            'compression' => $object(['enabled' => $flag, 'min_size' => $count, 'level' => Field::integer(1, 9)]),
            'conditional' => $object(['enabled' => $flag]),
            'cors' => $object([
                'allow_origin' => $strings,
                'allow_methods' => $strings,
                'allow_headers' => $strings,
                'expose_headers' => $strings,
                'allow_credentials' => $flag,
                'max_age' => $count,
            ]),
            'database' => $object([
                'default' => $text,
                'connections' => $map(['mysql' => $connection, 'pgsql' => $connection, 'sqlite' => $connection]),
                'migrations' => $object(['table' => $text, 'directory' => $text]),
            ]),
            'devtools' => $object([
                'enabled' => $flag,
                'environment' => $text,
                'sample_rate' => $fraction,
                'toolbar' => $object([
                    'enabled' => $flag,
                    'inject_html' => $flag,
                    'api_header' => $text,
                    'max_payload_kb' => $positive,
                ]),
                'storage' => $object([
                    'driver' => $text,
                    'path' => $text,
                    'retention_days' => $count,
                    'max_profiles' => $count,
                ]),
                'collectors' => $map([
                    'request' => $flag,
                    'route' => $flag,
                    'middleware' => $flag,
                    'query' => $flag,
                    'cache' => $flag,
                    'event' => $flag,
                    'container' => $flag,
                    'entity' => $flag,
                    'config' => $flag,
                    'auth' => $flag,
                    'session' => $flag,
                    'validation' => $flag,
                    'openapi' => $flag,
                    'exception' => $flag,
                    'telemetry' => $flag,
                ]),
                'redaction' => $object(['enabled' => $flag, 'keys' => $strings]),
                'thresholds' => $object([
                    'slow_request_ms' => $duration,
                    'slow_query_ms' => $duration,
                    'n_plus_one_count' => $count,
                    'high_memory_mb' => $count,
                ]),
                'production' => $object([
                    'enabled' => $flag,
                    'sample_rate' => $fraction,
                    'toolbar' => $flag,
                    'require_signed_access' => $flag,
                    'export_sanitized_only' => $flag,
                ]),
                'security' => $object(['allowed_ips' => $strings, 'require_auth' => $flag, 'role' => $text]),
            ]),
            'etag' => $object(['enabled' => $flag, 'weak' => $flag]),
            'feature_flags' => $object([
                'driver' => $text,
                'table' => $text,
                'redis' => $object(['prefix' => $text, 'ttl' => $count]),
            ]),
            'files' => $object([
                'default_disk' => $text,
                'default' => $text,
                'max_bytes' => $positive,
                'mime_allow' => $strings,
                'disks' => $map([
                    'local' => $object([
                        ...$disk,
                        'root' => $text,
                        'permissions' => $object(['dir' => $count, 'file' => $count]),
                    ]),
                    's3' => $object([...$cloudDisk, 'region' => $text]),
                    'gcs' => $object([...$cloudDisk, 'project_id' => $text, 'key_file_path' => $text]),
                ]),
                'image' => $object(['driver' => $text, 'quality' => Field::integer(0, 100)]),
                'upload' => $object([
                    'max_size' => $positive,
                    'chunk_size' => $positive,
                    'chunk_expiry' => $positive,
                    'temp_dir' => $text,
                    'allowed_mimes' => $strings,
                ]),
                'database' => $object([
                    'enabled' => $flag,
                    'tables' => $object(['files' => $text, 'conversions' => $text]),
                    'track_access' => $flag,
                    'soft_delete' => $flag,
                ]),
                'rate_limiting' => $object([
                    'uploads_per_minute' => $count,
                    'bytes_per_hour' => $count,
                    'concurrent_uploads' => $count,
                ]),
                'garbage_collection' => $object([
                    'deleted_files_days' => $count,
                    'incomplete_uploads_hours' => $count,
                    'unused_conversions_days' => $count,
                ]),
            ]),
            'health' => $object([
                'enabled' => $flag,
                'simple_path' => $text,
                'detailed_path' => $text,
                'cache_ttl' => $count,
                'checks' => $strings,
                'disk_path' => $text,
                'disk_threshold_percent' => Field::integer(0, 100),
            ]),
            'http_client' => $object([
                'timeout' => $duration,
                'connect_timeout' => $duration,
                'verify_ssl' => $flag,
                'max_redirects' => $count,
                'user_agent' => $text,
                'pool_size' => $positive,
                'throw_on_error' => $flag,
                'retry' => $object([
                    'max_attempts' => $count,
                    'backoff' => $text,
                    'base_delay' => $count,
                    'max_delay' => $count,
                ]),
                'logging' => $object(['enabled' => $flag, 'level' => $text, 'body_limit' => $count]),
                'rate_limit' => $object(['max_per_second' => $duration]),
            ]),
            'i18n' => $object([
                'locale' => $text,
                'fallback' => $text,
                'path' => $text,
                'supported_locales' => $strings,
            ]),
            'inertia' => $object(['root_view' => $text, 'ssr' => $object(['enabled' => $flag, 'url' => $text])]),
            // Both logging.mlc and observability.mlc contribute here. Keep the
            // container open for provider extensions such as handlers, whose
            // entries can be either strings or objects (no union in Field).
            'logging' => $map([
                'enabled' => $flag,
                'default' => $text,
                'channels' => $map([
                    'stack' => $object(['driver' => $text, 'channels' => $strings]),
                    'daily' => $fileChannel,
                    'single' => $fileChannel,
                    'console' => $object([
                        'driver' => $text,
                        'level' => $text,
                        'colorize' => $flag,
                        'format' => $text,
                    ]),
                    'emergency' => $fileChannel,
                    'null' => $object(['driver' => $text]),
                ]),
                'php_errors' => $object(['enabled' => $flag, 'display' => $text, 'file' => $text]),
                'structured' => $flag,
                'format' => $text,
                'inject_request_id' => $flag,
                'inject_correlation_id' => $flag,
                'inject_user_id' => $flag,
                'inject_route' => $flag,
                'inject_duration' => $flag,
                'channel' => $text,
                'path' => $text,
                'level' => $text,
                'max_files' => $count,
                'json' => $flag,
            ]),
            'mail' => $object([
                'driver' => $optionalText,
                'default' => $text,
                'from' => $object(['address' => $text, 'name' => $text]),
                'drivers' => $map([
                    'smtp' => $smtp,
                    'sendmail' => $sendmail,
                    'mailgun' => $object(['domain' => $text, 'secret' => $optionalText, 'region' => $text]),
                    'monkeys_mail' => $object(['api_key' => $optionalText, 'domain' => $text]),
                    'null' => $object([]),
                ]),
                'mailers' => $map(['smtp' => $smtp, 'sendmail' => $sendmail, 'log' => $object(['channel' => $text])]),
                'rate_limiter' => $object([
                    'key' => $text,
                    'limit' => $positive,
                    'seconds' => $positive,
                    'storage_path' => $text,
                ]),
            ]),
            'maintenance' => $object(['allowed_ips' => $strings, 'secret' => $optionalText]),
            'markdown' => $object([
                'extensions' => $object(['strikethrough' => $flag, 'task_lists' => $flag, 'tables' => $flag]),
                'escape_html' => $flag,
                'allow_scripts' => $flag,
            ]),
            'mcp' => $object([
                'server' => $object(['name' => $text, 'version' => $text]),
                'transport' => $text,
                'endpoint' => $text,
                'protocol_version' => $text,
                'http' => $object(['bearer_token' => $optionalText, 'allowed_origins' => $strings]),
                // The stock MLC declares a single object; the package also accepts
                // a list of entries. The current Field API cannot express both shapes.
                'scan' => $map(),
                'logging' => $object(['enabled' => $flag, 'level' => $text]),
            ]),
            'metrics' => $object([
                'enabled' => $flag,
                'path' => $text,
                'namespace' => $text,
                'standard_metrics' => $strings,
                'storage' => $text,
                'redis_host' => $text,
                'redis_port' => $port,
            ]),
            'middleware' => $object([
                'global' => $strings,
                // Additional alias names are application-defined. Field does not
                // support validating arbitrary map values against a common type.
                'aliases' => $map([
                    'auth' => $text,
                    'csrf' => $text,
                    'throttle' => $text,
                    'cors' => $text,
                    'csp' => $text,
                    'signed' => $text,
                    'deprecated' => $text,
                    'inertia' => $text,
                    'feature' => $text,
                    'webhook' => $text,
                ]),
            ]),
            'notifications' => $object([
                'channels' => $strings,
                'slack' => $object(['webhook_url' => $optionalText]),
                'teams' => $object(['webhook_url' => $optionalText]),
                'database' => $object(['table' => $text]),
                'sms' => $object([
                    'driver' => Field::string(['twilio', 'vonage']),
                    'twilio' => $object(['account_sid' => $optionalText, 'auth_token' => $optionalText, 'from' => $optionalText]),
                    'vonage' => $object(['api_key' => $optionalText, 'api_secret' => $optionalText, 'from' => $optionalText]),
                ]),
                'push' => $object([
                    'default' => Field::string(['fcm', 'apns']),
                    'fcm' => $object(['credentials' => $optionalText]),
                    'apns' => $object([
                        'team_id' => $optionalText,
                        'key_id' => $optionalText,
                        'topic' => $optionalText,
                        'private_key' => $optionalText,
                        'sandbox' => $flag,
                    ]),
                ]),
            ]),
            'openapi' => $object([
                'enabled' => $flag,
                'title' => $text,
                'version' => $text,
                'description' => $text,
                'json_path' => $text,
                'doc_path' => $text,
                'ui_path' => $text,
                'ui_theme' => $text,
                'dark_mode' => $flag,
                'swagger_path' => $text,
                'redoc_path' => $text,
                'servers' => Field::listOf($object(['url' => $text, 'description' => $text, 'variables' => $map()])),
            ]),
            'performance' => $object(['compile_container' => $flag, 'preload' => $flag]),
            'queue' => $object([
                'default' => $optionalText,
                'app_key' => $optionalText,
                'settings' => $object([
                    'default_queue' => $text,
                    'failed_queue' => $text,
                    'queue_prefix' => $text,
                    'retry_after' => $positive,
                    'visibility_timeout' => $positive,
                    'max_attempts' => $positive,
                    'path' => $text,
                ]),
                'stores' => $map([
                    'redis' => $object($redis),
                    'database' => $object(['table' => $text, 'failed_table' => $text]),
                    'sqs' => $object([
                        'region' => $optionalText,
                        'endpoint' => $optionalText,
                        'url_prefix' => $optionalText,
                        'wait_time' => Field::integer(min: 0, max: 20),
                        'key' => $optionalText,
                        'secret' => $optionalText,
                        'token' => $optionalText,
                    ]),
                    'null' => $object([]),
                ]),
                'routing' => $map(),
                'batch_table' => $text,
                'connections' => $map([
                    'database' => $object(['table' => $text, 'queue' => $text, 'retry' => $positive]),
                    'redis' => $object([
                        'connection' => $text,
                        'queue' => $text,
                        'retry' => $positive,
                        'block_for' => $count->nullable(),
                    ]),
                    'sync' => $object([]),
                ]),
                'worker' => $object([
                    'sleep' => $count,
                    'max_tries' => $count,
                    'memory' => $count,
                    'timeout' => $count,
                    'delayed_check_interval' => $count,
                ]),
                'rate_limiter' => $object(['max_attempts' => $positive, 'decay_seconds' => $positive]),
            ]),
            'rate_limit' => $object(['max_requests' => $positive, 'window_seconds' => $positive]),
            'redis' => $object($redis),
            'routing' => $object([
                'global_middleware' => $strings,
                // Custom group names are supported; validate the conventional names.
                'middleware_groups' => $map(['web' => $strings, 'api' => $strings]),
            ]),
            'search' => $object([
                'driver' => $optionalText,
                'meilisearch' => $object(['host' => $text, 'key' => $optionalText]),
                'database' => $object(['mode' => $text]),
            ]),
            'security' => $object([
                'trusted_proxies' => $strings,
                'trusted_proxy_header' => Field::string(['none', 'x-forwarded-for']),
                'headers' => $object([
                    'preset' => Field::string(['strict', 'relaxed', 'api']),
                    'hsts_max_age' => $count,
                    'hsts_subdomains' => $flag,
                    'hsts_preload' => $flag,
                    'frame_options' => $text,
                    'content_type' => $text,
                    'referrer_policy' => $text,
                    'permissions_policy' => $text,
                ]),
                // Legacy framework examples also expose these at the root.
                'frame_options' => $text,
                'referrer_policy' => $text,
                'permissions_policy' => $text,
                'trusted_headers' => $strings,
                'hsts' => $object([
                    'enabled' => $flag,
                    'max_age' => $count,
                    'subdomains' => $flag,
                    'preload' => $flag,
                ]),
                'csp' => $object([
                    'enabled' => $flag,
                    'report_only' => $flag,
                    // Open names, with either source strings or lists handled by the provider.
                    'directives' => $map(),
                    'report_uri' => $optionalText,
                ]),
                'csrf' => $object(['except' => $strings, 'token_field' => $text, 'header_name' => $text]),
                'password' => $object([
                    'algorithm' => $text,
                    'memory_cost' => $positive,
                    'time_cost' => $positive,
                    'threads' => $positive,
                    'bcrypt_cost' => Field::integer(4, 31),
                    'pwned_check' => $flag,
                    'pwned_threshold' => $positive,
                    'pwned_cache_ttl' => $count,
                ]),
                'audit' => $object(['enabled' => $flag, 'log_path' => $text, 'driver' => $text]),
                'signed_urls' => $object(['protected' => $strings]),
                'gdpr' => $object(['enabled' => $flag, 'default_strategy' => $text]),
                'sql_guard' => $object(['enabled' => $flag, 'reject_interpolation' => $flag]),
            ]),
            // Applications also add unrelated external services to this section.
            'services' => $map([
                'oauth' => $map([
                    'google' => $object($oauth),
                    'github' => $object($oauth),
                    'gitlab' => $object([...$oauth, 'url' => $text]),
                    'facebook' => $object($oauth),
                    'x' => $object($oauth),
                    'microsoft' => $object([...$oauth, 'tenant' => $text]),
                ]),
            ]),
            'serializer' => $object([
                'naming_strategy' => Field::string(['identity', 'snake_case', 'camelCase', 'kebab-case']),
                'json' => $object(['pretty_print' => $flag]),
                'xml' => $object(['root_tag' => $text]),
                'csv' => $object(['delimiter' => $text, 'bom' => $flag, 'escape_formulas' => $flag]),
            ]),
            'session' => $object([
                'driver' => $text,
                'enabled' => $flag,
                'lifetime' => $positive,
                'encrypt' => $flag,
                'except' => $strings,
                'file' => $object(['path' => $text]),
                'database' => $object(['table' => $text]),
                'redis' => $object(['connection' => $text, 'prefix' => $text]),
                'cookie' => $object([
                    'name' => $text,
                    'lifetime' => $count,
                    'path' => $text,
                    'domain' => $optionalText,
                    'secure' => $flag,
                    'httponly' => $flag,
                    'same_site' => $text,
                ]),
            ]),
            'sockets' => $object([
                'driver' => $text,
                'registry' => $text,
                'broadcast' => $text,
                'broadcaster' => $text,
                'formatter' => $text,
                'host' => $text,
                'port' => $port,
                'unix' => $object(['path' => $text]),
                'redis' => $object(['channel' => $text]),
                'options' => $object([
                    'max_message_size' => $positive,
                    'write_buffer_size' => $positive,
                    'heartbeat_interval' => $count,
                    'idle_timeout' => $count,
                    'ping_interval' => $count,
                ]),
                'security' => $object(['allowed_origins' => $strings]),
            ]),
            'telemetry' => $object([
                'enabled' => $flag,
                'service_name' => $text,
                'sampling_rate' => $fraction,
                'metrics' => $object(['driver' => $text, 'path' => $text, 'enabled' => $flag, 'namespace' => $text]),
                'tracing' => $object(['enabled' => $flag, 'exporter' => $text, 'endpoint' => $text]),
                'logging' => $object(['format' => $text, 'include_stacktraces' => $flag]),
            ]),
            'tracing' => $object([
                'enabled' => $flag,
                'exporter' => $text,
                'endpoint' => $text,
                'sampling_rate' => $fraction,
                'service_name' => $text,
                'service_version' => $text,
                'timeout' => $duration,
            ]),
            'vite' => $object(['dev_server' => $text, 'build_path' => $text, 'manifest' => $text]),
            'webhooks' => $object([
                'driver' => $text,
                'secret' => $optionalText,
                'algorithm' => $text,
                'timeout' => $duration,
                'max_retries' => $count,
                'retry' => $object(['max_attempts' => $count, 'backoff' => Field::listOf($count)]),
                'tables' => $object(['webhooks' => $text, 'deliveries' => $text]),
            ]),
        ]);
    }
}

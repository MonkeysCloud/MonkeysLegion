<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\Config;

use PHPUnit\Framework\TestCase;

final class EnvironmentBootstrapTest extends TestCase
{
    public function testExportedEnvironmentTakesPriorityWhenSapiDoesNotPopulateEnv(): void
    {
        $root = sys_get_temp_dir() . '/ml-bootstrap-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($root, 0700));
        try {
            file_put_contents($root . '/.env', "APP_ENV=local\nAPP_DEBUG=true\n");
            $bootstrap = dirname(__DIR__, 2) . '/bootstrap/env.php';
            $code = 'function base_path(): string { return $GLOBALS["argv"][1]; }'
                . 'unset($_SERVER["APP_ENV"], $_SERVER["APP_DEBUG"]); require $argv[2];'
                . 'echo json_encode([$_ENV["APP_ENV"], getenv("APP_ENV"), ini_get("display_errors")]);';
            $process = proc_open([PHP_BINARY, '-d', 'variables_order=GPCS', '-r', $code, $root, $bootstrap],
                [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['APP_ENV' => 'production', 'APP_DEBUG' => 'false']);
            self::assertIsResource($process);
            $output = stream_get_contents($pipes[1]);
            $errors = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(0, proc_close($process), $errors ?: '');
            self::assertSame(['production', 'production', '0'], json_decode((string) $output, true, flags: JSON_THROW_ON_ERROR));
        } finally {
            unlink($root . '/.env');
            rmdir($root);
        }
    }
}

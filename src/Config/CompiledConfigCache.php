<?php

declare(strict_types=1);

namespace MonkeysLegion\Config;

use RuntimeException;

/** File storage for the production MLC snapshot, which may contain secrets. */
final readonly class CompiledConfigCache
{
    public function __construct(private string $root)
    {
    }

    public function path(): string
    {
        return $this->root . '/var/cache/config.compiled.php';
    }

    /** @return array<array-key, mixed>|null */
    public function load(): ?array
    {
        $path = $this->path();
        clearstatcache(true, $path);
        if ($this->hasLinkedDirectory() || is_link($path) || !is_file($path)) {
            return null;
        }

        $mode = @fileperms($path);
        if ($mode === false || ($mode & 0077) !== 0 || !is_readable($path)) {
            // Do not reuse legacy caches that were created with public permissions.
            return null;
        }

        try {
            $data = @require $path;
        } catch (\Error $e) {
            // A concurrent clear can remove the file between is_file() and require.
            clearstatcache(true, $path);
            if (!is_file($path)) {
                return null;
            }
            throw $e;
        }

        return is_array($data) ? $data : null;
    }

    /** @param array<array-key, mixed> $data */
    public function store(array $data): void
    {
        $path = $this->path();
        $dir = dirname($path);
        $this->assertUnlinkedDirectory();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Could not create the configuration cache directory.');
        }
        $this->assertUnlinkedDirectory();
        $directory = realpath($dir);
        if ($directory === false) {
            throw new RuntimeException('Could not resolve the configuration cache directory.');
        }

        // tempnam creates an exclusive private file; reject its fallback to the system temp directory.
        $temporary = @tempnam($directory, '.config-');
        if ($temporary === false) {
            throw new RuntimeException('Could not create a configuration cache temporary file.');
        }

        try {
            if (dirname($temporary) !== $directory || !@chmod($temporary, 0600)) {
                throw new RuntimeException('Could not secure the configuration cache temporary file.');
            }

            $content = '<?php return ' . var_export($data, true) . ";\n";
            if (@file_put_contents($temporary, $content) !== strlen($content)) {
                throw new RuntimeException('Could not write the complete configuration cache.');
            }
            if (!@rename($temporary, $path)) {
                throw new RuntimeException('Could not replace the configuration cache.');
            }
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }

        self::invalidate($path);
    }

    public function clear(): bool
    {
        $this->assertUnlinkedDirectory();
        $path = $this->path();
        clearstatcache(true, $path);
        if (!file_exists($path) && !is_link($path)) {
            return false;
        }

        self::invalidate($path);
        if (!@unlink($path)) {
            throw new RuntimeException('Could not remove the configuration cache.');
        }

        return true;
    }

    private function assertUnlinkedDirectory(): void
    {
        if ($this->hasLinkedDirectory()) {
            throw new RuntimeException('Configuration cache directory must not be a symbolic link.');
        }
    }

    private function hasLinkedDirectory(): bool
    {
        return is_link($this->root . '/var') || is_link($this->root . '/var/cache');
    }

    private static function invalidate(string $path): void
    {
        clearstatcache(true, $path);
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
    }
}

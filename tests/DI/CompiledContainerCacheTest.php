<?php

declare(strict_types=1);

namespace MonkeysLegion\Tests\DI;

use MonkeysLegion\DI\CompiledContainerCache;
use PHPUnit\Framework\TestCase;

/**
 * @covers \MonkeysLegion\DI\CompiledContainerCache
 */
final class CompiledContainerCacheTest extends TestCase
{
    private string $cacheDir;

    protected function setUp(): void
    {
        $this->cacheDir = sys_get_temp_dir() . '/ml_test_cache_' . bin2hex(random_bytes(4));
        mkdir($this->cacheDir, 0755, true);
    }

    protected function tearDown(): void
    {
        $this->recursiveDelete($this->cacheDir);
    }

    /**
     * Write a cache fixture the way compile() does — owner-only, so load()
     * treats it as a real cache rather than a public-permissioned legacy file.
     */
    private function writeCache(string $path, string $content): void
    {
        file_put_contents($path, $content);
        chmod($path, 0600);
    }

    private function recursiveDelete(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        foreach (new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        ) as $item) {
            /** @var \SplFileInfo $item */
            // Symlinks must be unlinked, not rmdir'd — isDir() follows them.
            if ($item->isLink() || !$item->isDir()) {
                unlink($item->getPathname());
            } else {
                rmdir($item->getPathname());
            }
        }

        rmdir($dir);
    }

    public function testExistsReturnsFalseForMissingFile(): void
    {
        $this->assertFalse(CompiledContainerCache::exists($this->cacheDir . '/nope.php'));
    }

    public function testExistsReturnsTrueForExistingFile(): void
    {
        $path = $this->cacheDir . '/exists.php';
        file_put_contents($path, '<?php return [];');

        $this->assertTrue(CompiledContainerCache::exists($path));
    }

    public function testLoadReturnsNullForMissingFile(): void
    {
        $this->assertNull(CompiledContainerCache::load($this->cacheDir . '/missing.php'));
    }

    public function testLoadReturnsArrayFromValidCache(): void
    {
        $path = $this->cacheDir . '/valid.php';
        $this->writeCache($path, '<?php return ["foo" => "bar"];');

        $result = CompiledContainerCache::load($path);

        $this->assertIsArray($result);
        $this->assertSame(['foo' => 'bar'], $result);
    }

    public function testLoadReturnsNullForNonArrayReturn(): void
    {
        $path = $this->cacheDir . '/string.php';
        $this->writeCache($path, '<?php return "not an array";');

        $this->assertNull(CompiledContainerCache::load($path));
    }

    public function testLoadReturnsNullForInvalidPhp(): void
    {
        $path = $this->cacheDir . '/broken.php';
        $this->writeCache($path, '<?php throw new \RuntimeException("boom");');

        $this->assertNull(CompiledContainerCache::load($path));
    }

    public function testCompileWritesCacheableDefinitions(): void
    {
        $path = $this->cacheDir . '/compiled.php';

        $definitions = [
            'app.name'    => 'MonkeysLegion',
            'app.version' => '2.0.0',
            'debug'       => true,
        ];

        CompiledContainerCache::compile($path, $definitions);

        $this->assertFileExists($path);

        $loaded = require $path;
        $this->assertIsArray($loaded);
        $this->assertSame('MonkeysLegion', $loaded['app.name']);
        $this->assertSame('2.0.0', $loaded['app.version']);
        $this->assertTrue($loaded['debug']);
    }

    public function testCompileSkipsClosures(): void
    {
        $path = $this->cacheDir . '/no_closures.php';

        $definitions = [
            'scalar'  => 42,
            'closure' => fn(): string => 'hello',
            'objects' => new \stdClass(),
        ];

        CompiledContainerCache::compile($path, $definitions);

        $this->assertFileExists($path);

        $loaded = require $path;
        $this->assertArrayHasKey('scalar', $loaded);
        $this->assertArrayNotHasKey('closure', $loaded);
        $this->assertArrayNotHasKey('objects', $loaded);
    }

    public function testCompileSkipsEmptyDefinitions(): void
    {
        $path = $this->cacheDir . '/empty.php';

        // All closures = nothing cacheable
        CompiledContainerCache::compile($path, [
            'a' => fn(): int => 1,
            'b' => fn(): int => 2,
        ]);

        $this->assertFileDoesNotExist($path);
    }

    public function testCompileCreatesDirectoryIfMissing(): void
    {
        $nestedDir = $this->cacheDir . '/deep/nested';
        $path = $nestedDir . '/compiled.php';

        CompiledContainerCache::compile($path, ['key' => 'value']);

        $this->assertFileExists($path);
    }

    public function testClearRemovesFile(): void
    {
        $path = $this->cacheDir . '/to_clear.php';
        file_put_contents($path, '<?php return [];');

        $this->assertFileExists($path);

        CompiledContainerCache::clear($path);

        $this->assertFileDoesNotExist($path);
    }

    public function testClearDoesNothingForMissingFile(): void
    {
        // Should not throw
        CompiledContainerCache::clear($this->cacheDir . '/nonexistent.php');
        $this->assertTrue(true);
    }

    public function testIsValidReturnsTrueForValidCache(): void
    {
        $path = $this->cacheDir . '/valid_check.php';
        $this->writeCache($path, '<?php return ["key" => "val"];');

        $this->assertTrue(CompiledContainerCache::isValid($path));
    }

    public function testIsValidReturnsFalseForEmptyCache(): void
    {
        $path = $this->cacheDir . '/empty_check.php';
        $this->writeCache($path, '<?php return [];');

        $this->assertFalse(CompiledContainerCache::isValid($path));
    }

    public function testIsValidReturnsFalseForMissingFile(): void
    {
        $this->assertFalse(CompiledContainerCache::isValid($this->cacheDir . '/nope.php'));
    }

    public function testCompileWritesOwnerOnlyCacheFile(): void
    {
        $path = $this->cacheDir . '/owner_only.php';

        CompiledContainerCache::compile($path, ['key' => 'value']);

        $this->assertFileExists($path);
        $this->assertSame(0600, fileperms($path) & 0777);
    }

    public function testCompileCreatesOwnerOnlyDirectory(): void
    {
        $nested = $this->cacheDir . '/private/nested';

        CompiledContainerCache::compile($nested . '/compiled.php', ['key' => 'value']);

        $this->assertDirectoryExists($nested);
        $this->assertSame(0700, fileperms($nested) & 0777);
    }

    public function testLoadRefusesPubliclyReadableCache(): void
    {
        $path = $this->cacheDir . '/public.php';
        file_put_contents($path, '<?php return ["secret" => "value"];');
        chmod($path, 0644);

        $this->assertNull(CompiledContainerCache::load($path));
        $this->assertFalse(CompiledContainerCache::isValid($path));
    }

    public function testLoadRefusesGroupReadableCache(): void
    {
        $path = $this->cacheDir . '/group.php';
        file_put_contents($path, '<?php return ["secret" => "value"];');
        chmod($path, 0640);

        $this->assertNull(CompiledContainerCache::load($path));
    }

    public function testLoadRefusesSymlinkedCache(): void
    {
        $target = $this->cacheDir . '/real.php';
        CompiledContainerCache::compile($target, ['key' => 'value']);

        $link = $this->cacheDir . '/link.php';
        $this->assertTrue(symlink($target, $link));

        $this->assertNull(CompiledContainerCache::load($link));
    }

    public function testCompileRefusesSymlinkedDirectory(): void
    {
        $realDir = $this->cacheDir . '/real_dir';
        mkdir($realDir, 0700, true);

        $linkDir = $this->cacheDir . '/link_dir';
        $this->assertTrue(symlink($realDir, $linkDir));

        CompiledContainerCache::compile($linkDir . '/compiled.php', ['key' => 'value']);

        $this->assertFileDoesNotExist($realDir . '/compiled.php');
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework;

use MonkeysLegion\Cli\CliKernel;
use MonkeysLegion\Config\AppConfig;
use MonkeysLegion\Config\ConfigLoader;
use MonkeysLegion\Config\Providers\AuthProvider;
use MonkeysLegion\Env\Repositories\NativeEnvRepository;
use MonkeysLegion\DI\Container;
use MonkeysLegion\DI\ContainerBuilder;
use MonkeysLegion\DI\CompiledContainerCache;
use MonkeysLegion\Framework\Provider\ProviderScanner;
use MonkeysLegion\Contracts\ServiceProviderInterface as ContractsInterface;
use MonkeysLegion\Config\Providers\ServiceProviderInterface;
use MonkeysLegion\Core\Attribute\Provider;
use MonkeysLegion\Mlc\Config as MlcConfig;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Central application orchestrator for MonkeysLegion v2.
 *
 * Provides a fluent builder API for configuring and booting the framework:
 *   Application::create(basePath: '/app')
 *       ->withProviders([...])
 *       ->withMiddleware([...])
 *       ->run();
 */
final class Application
{
    /** @var array<class-string<ContractsInterface>> */
    private array $additionalProviders = [];

    /** @var array<class-string> */
    private array $additionalMiddleware = [];

    /** @var array<string, mixed> */
    private array $bindings = [];

    private ?Container $container = null;
    private ?RequestHandlerInterface $workerHandler = null;

    public readonly string $environment;

    public readonly bool $debug;

    /** @var array<class-string>|null Memoized composer extra providers */
    private static ?array $extrasCache = null;

    private function __construct(
        public readonly string $basePath,
        private readonly bool $worker = false,
    ) {
        $env = new NativeEnvRepository();
        $this->environment = $env->get('APP_ENV', 'production') ?? 'production';
        $this->debug = filter_var($env->get('APP_DEBUG', 'false'), FILTER_VALIDATE_BOOLEAN);
    }

    public static function create(string $basePath): self
    {
        return new self(basePath: $basePath);
    }

    /** Experimental boot path for sequential, buffered HTTP worker pipelines. */
    public static function createWorker(string $basePath): self
    {
        return new self(basePath: $basePath, worker: true);
    }

    public function workerHandler(): RequestHandlerInterface
    {
        if (!$this->worker) {
            throw new \LogicException('Create a worker application before requesting a worker handler.');
        }
        return $this->workerHandler ??= (new Kernel($this->boot(), $this))->sequentialHandler();
    }

    /**
     * @param array<class-string<ContractsInterface>> $providers
     */
    public function withProviders(array $providers): self
    {
        $this->additionalProviders = array_merge($this->additionalProviders, $providers);
        return $this;
    }

    /**
     * Register additional middleware classes to prepend to the HTTP pipeline.
     *
     * These are stored and made available to the Kernel via the container
     * under the 'app.middleware' key so the pipeline can pick them up.
     *
     * @param array<class-string> $middleware
     */
    public function withMiddleware(array $middleware): self
    {
        $this->additionalMiddleware = array_merge($this->additionalMiddleware, $middleware);
        return $this;
    }

    /**
     * @param array<string, callable|object> $bindings
     */
    public function withBindings(array $bindings): self
    {
        $this->bindings = array_merge($this->bindings, $bindings);
        return $this;
    }

    public function run(): void
    {
        if ($this->worker) {
            throw new \LogicException('Use workerHandler() with an explicit runtime adapter.');
        }
        if (PHP_SAPI === 'cli' && is_callable([CliKernel::class, 'runConfigCacheCommand'])) {
            $exitCode = CliKernel::runConfigCacheCommand($_SERVER['argv'] ?? [], $this->basePath);
            if ($exitCode !== null) {
                exit($exitCode);
            }
        }

        $container = $this->boot();

        if (PHP_SAPI === 'cli') {
            $this->runCli($container);
            return;
        }

        $this->runHttp($container);
    }

    public function boot(): Container
    {
        if ($this->container !== null) {
            return $this->container;
        }

        // ── Load MLC configuration ───────────────────────────────────
        $mlcConfig = ConfigLoader::loadMlc($this->basePath . '/config');
        AuthProvider::validateJwtConfiguration(
            $mlcConfig,
            (new NativeEnvRepository())->get('APP_ENV', 'production') ?? 'production',
        );

        // ── Base definitions (always present, cached or not) ─────────
        $baseDefinitions = [
            self::class              => fn(): self => $this,
            ContainerInterface::class => fn(Container $c): Container => $c,
            MlcConfig::class         => fn(): MlcConfig => $mlcConfig,
            'app.middleware'          => fn(): array => $this->additionalMiddleware,
        ];

        // ── Try compiled container cache (production only) ───────────
        $cachePath = $this->basePath . '/var/cache/container.compiled.php';
        $isProduction = !$this->worker && $this->environment === 'production';

        if ($isProduction && CompiledContainerCache::exists($cachePath)) {
            $cached = CompiledContainerCache::load($cachePath);

            if ($cached !== null) {
                $this->container = (new ContainerBuilder())
                    ->addDefinitions($baseDefinitions)
                    ->addDefinitions($cached)
                    ->build();

                return $this->container;
            }
        }

        // ── Build fresh container ────────────────────────────────────
        $builder = new ContainerBuilder();
        $builder->addDefinitions($baseDefinitions);

        // User bindings
        if ($this->bindings !== []) {
            $builder->addDefinitions($this->bindings);
        }

        // Core providers + user providers via AppConfig
        $appConfig = new AppConfig();
        $context = !$this->worker && PHP_SAPI === 'cli' ? 'cli' : 'http';
        $allDefinitions = $appConfig($context);
        $builder->addDefinitions($allDefinitions);

        // ── Scan for #[Provider] / ServiceProviderInterface ─────────
        $scanner = new ProviderScanner();
        $appProvidersDir = $this->basePath . '/app/Providers';
        $scannedClasses = [];

        if (is_dir($appProvidersDir)) {
            $scannedClasses = $scanner->scan($appProvidersDir, 'App\\Providers', attributeRequired: false);
        }

        $extras = self::registerExtras($this->basePath);

        // Deduplicate while preserving order
        $allProviderClasses = array_values(array_unique([
            ...$scannedClasses,
            ...$extras,
            ...$this->additionalProviders,
        ]));

        /** @var object[] $activeProviders */
        $activeProviders = [];

        foreach ($allProviderClasses as $className) {
            $reflection = new \ReflectionClass($className);

            // Skip abstract classes — they cannot be instantiated
            if ($reflection->isAbstract()) {
                continue;
            }

            $isAppProvider = str_starts_with($className, 'App\\Providers');
            $hasInterface = $reflection->implementsInterface(ContractsInterface::class)
                         || $reflection->implementsInterface(ServiceProviderInterface::class);

            if ($isAppProvider && !$hasInterface) {
                throw new \RuntimeException("App provider [{$className}] MUST implement ServiceProviderInterface.");
            }

            // Determine context (Attribute priority, then Interface)
            $providerContext = 'all';
            $attrs = $reflection->getAttributes(Provider::class);

            if (!empty($attrs)) {
                $providerContext = $attrs[0]->newInstance()->context;
            } elseif ($hasInterface) {
                /** @var ContractsInterface|ServiceProviderInterface $instance */
                $instance = $reflection->newInstanceWithoutConstructor();
                try {
                    $providerContext = $instance->context();
                } catch (\Throwable) {
                    $providerContext = 'all';
                }
            }

            if ($providerContext !== 'all' && $providerContext !== $context) {
                continue;
            }

            $provider = new $className();
            $activeProviders[] = $provider;

            // 1. Pure definitions (V2 modern flow)
            if ($provider instanceof ContractsInterface || $provider instanceof ServiceProviderInterface) {
                $builder->addDefinitions($provider->getDefinitions());
            } elseif (method_exists($provider, 'getDefinitions')) {
                /** @noinspection PhpUndefinedMethodInspection */
                $builder->addDefinitions($provider->getDefinitions());
            }
        }

        // ── Build Container and set Global Instance ──────────────────
        if ($this->worker) {
            // A shared root must never materialize a request from process globals.
            $builder->scoped(ServerRequestInterface::class);
        }
        $this->container = $builder->build();
        Container::setInstance($this->container);

        // ── Imperative Registration Phase ────────────────────────────
        // Some providers use a register() method to manually set services.
        // We use the container's call() method to auto-resolve dependencies.
        foreach ($activeProviders as $provider) {
            if (method_exists($provider, 'register')) {
                $this->container->call([$provider, 'register']);
            }
        }

        // ── Compile cache for production ─────────────────────────────
        // Collects all scalar/array definitions that survived the
        // Closure/Object filter. The closures (service factories) are
        // re-provided on boot by the providers; what we cache here are
        // the resolved config values, flags, etc.
        if ($isProduction) {
            CompiledContainerCache::compile($cachePath, $allDefinitions + $this->bindings);
        }

        return $this->container;
    }

    public function getContainer(): Container
    {
        return $this->boot();
    }

    /**
     * Reset the static extras cache (for testing only).
     *
     * @internal
     */
    public static function resetExtrasCache(): void
    {
        self::$extrasCache = null;
    }

    private function runHttp(Container $container): void
    {
        $kernel = new Kernel($container, $this);
        $kernel->handle();
    }

    private function runCli(Container $container): void
    {
        if (class_exists(\MonkeysLegion\Cli\CliKernel::class)) {
            /** @var \MonkeysLegion\Cli\CliKernel $kernel */
            $kernel = $container->get(\MonkeysLegion\Cli\CliKernel::class);

            $exitCode = $kernel->run($_SERVER['argv'] ?? []);
            exit($exitCode);
        }

        fwrite(STDERR, "MonkeysLegion CLI package not installed.\n");
        exit(1);
    }

    /**
     * Discover providers declared in composer.json "extra.monkeyslegion.providers".
     *
     * Results are memoized to avoid re-parsing installed.json on every boot.
     *
     * @return array<class-string>
     */
    private static function registerExtras(string $root): array
    {
        if (self::$extrasCache !== null) {
            return self::$extrasCache;
        }

        $installedJson = $root . '/vendor/composer/installed.json';

        if (!file_exists($installedJson)) {
            return self::$extrasCache = [];
        }

        $installedJsonContents = file_get_contents($installedJson);

        if ($installedJsonContents === false) {
            return self::$extrasCache = [];
        }

        $data = json_decode($installedJsonContents, true);

        if (!is_array($data)) {
            return self::$extrasCache = [];
        }

        // Handle both Composer 1.x (flat array) and 2.x (nested under 'packages')
        $packages = [];

        if (isset($data['packages']) && is_array($data['packages'])) {
            $packages = $data['packages'];
        } else {
            foreach ($data as $installedSet) {
                if (is_array($installedSet) && isset($installedSet['packages']) && is_array($installedSet['packages'])) {
                    $packages = array_merge($packages, $installedSet['packages']);
                }
            }
        }

        $composerExtraProviders = [];

        foreach ($packages as $package) {
            if (!is_array($package)) {
                continue;
            }

            if (isset($package['extra']['monkeyslegion']['providers']) && is_array($package['extra']['monkeyslegion']['providers'])) {
                foreach ($package['extra']['monkeyslegion']['providers'] as $provider) {
                    $composerExtraProviders[] = $provider;
                }
            }
        }

        // Filter: only keep providers that have #[Provider] attribute and deduplicate
        $seen = [];
        $filteredProviders = [];

        foreach ($composerExtraProviders as $providerClass) {
            if (isset($seen[$providerClass])) {
                continue;
            }

            $seen[$providerClass] = true;

            if (class_exists($providerClass)) {
                $reflectionClass = new \ReflectionClass($providerClass);
                $attributes = $reflectionClass->getAttributes(Provider::class);

                if (!empty($attributes)) {
                    $filteredProviders[] = $providerClass;
                }
            }
        }

        return self::$extrasCache = $filteredProviders;
    }
}

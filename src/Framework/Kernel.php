<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework;

use MonkeysLegion\DI\Container;
use MonkeysLegion\Http\Emitter\SapiEmitter;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Router\ControllerScanner;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * HTTP Kernel — manages the full request → response lifecycle.
 *
 * Uses the Router package's ControllerScanner for route discovery.
 */
final class Kernel
{
    private bool $routesLoaded = false;

    public function __construct(
        private readonly Container $container,
        private readonly Application $app,
    ) {}

    public function handle(): void
    {
        try {
            $request = $this->container->get(ServerRequestInterface::class);
            $response = $this->dispatch($request);
            $this->container->get(SapiEmitter::class)->emit($response);
        } catch (\Throwable $e) {
            $this->handleException($e);
        }
    }

    /**
     * Scan controller directories for route attributes and register them.
     */
    private function loadRoutes(): void
    {
        if (!$this->container->has(ControllerScanner::class)) {
            return;
        }

        /** @var ControllerScanner $scanner */
        $scanner = $this->container->get(ControllerScanner::class);

        $controllerDir = $this->app->basePath . '/app/Controller';

        if (is_dir($controllerDir)) {
            $scanner->scan($controllerDir, 'App\\Controller');
        }
    }

    /**
     * Dispatch an explicit request without emitting it. This does not provide request isolation.
     */
    public function dispatch(ServerRequestInterface $request): ResponseInterface
    {
        if (!$this->routesLoaded) {
            $this->loadRoutes();
            $this->routesLoaded = true;
        }

        /** @var MiddlewareDispatcher $dispatcher */
        $dispatcher = $this->container->get(MiddlewareDispatcher::class);
        return $dispatcher->handle($request);
    }

    private function handleException(\Throwable $e): void
    {
        $handler = new ExceptionHandler($this->container, $this->app);
        $handler->handle($e);
    }
}

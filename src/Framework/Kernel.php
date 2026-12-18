<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework;

use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Contracts\ResetInterface;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Middleware\ApiProblemDetailsMiddleware;
use MonkeysLegion\Framework\Runtime\ResettingRequestHandler;
use MonkeysLegion\Session\SessionManager;
use MonkeysLegion\Http\Emitter\SapiEmitter;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Http\Negotiation\ErrorNegotiation;
use MonkeysLegion\Router\ControllerScanner;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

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
        $request = null;
        try {
            $resolved = $this->container->get(ServerRequestInterface::class);
            if (!$resolved instanceof ServerRequestInterface) {
                throw new \UnexpectedValueException('The HTTP request binding must provide a server request.');
            }
            $request = $resolved;
            $response = $this->dispatch($request);
            /** @var SapiEmitter $emitter */
            $emitter = $this->container->get(SapiEmitter::class);
            $emitter->emit($response);
        } catch (\Throwable $e) {
            (new ExceptionHandler($this->container, $this->app))->handle($e, $request);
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

        if (ApiProblemDetailsMiddleware::matchesDefaultPath($request->getUri()->getPath())) {
            $request = $request->withAttribute(ErrorNegotiation::API_REQUEST_ATTRIBUTE, true);
        }

        /** @var MiddlewareDispatcher $dispatcher */
        $dispatcher = $this->container->get(MiddlewareDispatcher::class);
        return $dispatcher->handle($request);
    }

    /**
     * Opt-in lifecycle for sequential, fully buffered requests. Does not isolate other services.
     *
     * @param iterable<ResetInterface> $additionalServices
     */
    public function sequentialHandler(iterable $additionalServices = []): RequestHandlerInterface
    {
        $services = [];
        if ($this->container->has(SessionManager::class)) {
            $services[] = $this->container->get(SessionManager::class);
        }
        if ($this->container->has(AuthManager::class)) {
            array_push($services, ...$this->container->get(AuthManager::class)->getResettableGuards());
        }
        foreach ($additionalServices as $service) {
            $services[] = $service;
        }

        return new ResettingRequestHandler(new readonly class ($this) implements RequestHandlerInterface {
            public function __construct(private Kernel $kernel) {}

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->kernel->dispatch($request);
            }
        }, $services);
    }
}

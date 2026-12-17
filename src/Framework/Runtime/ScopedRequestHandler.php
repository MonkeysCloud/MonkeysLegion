<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework\Runtime;

use Closure;
use MonkeysLegion\DI\Container;
use MonkeysLegion\DI\RequestScope;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Opens a scope for an explicitly scoped, fully buffered pipeline. */
final readonly class ScopedRequestHandler implements RequestHandlerInterface
{
    /** @param Closure(RequestScope): RequestHandlerInterface $pipeline */
    public function __construct(private Container $root, private Closure $pipeline) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $scope = $this->root->createScope([ServerRequestInterface::class => $request]);
        try {
            return ($this->pipeline)($scope)->handle($request);
        } finally {
            $scope->close();
        }
    }
}

<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework\Middleware;

use MonkeysLegion\Http\Middleware\ErrorHandlerMiddleware;
use MonkeysLegion\Http\Negotiation\ErrorNegotiation;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Enables problem details for a matched API route, including its downstream middleware. */
final class ApiProblemDetailsMiddleware implements MiddlewareInterface
{
    public function __construct(private readonly ErrorHandlerMiddleware $errors) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        // The outer HTTP error handler cannot see PSR-7 request attributes added during routing.
        return $this->errors->process($request->withAttribute(ErrorNegotiation::API_REQUEST_ATTRIBUTE, true), $handler);
    }

    /** The framework's conventional API path, tested on segment boundaries. */
    public static function matchesDefaultPath(string $path): bool
    {
        return $path === '/api' || str_starts_with($path, '/api/');
    }
}

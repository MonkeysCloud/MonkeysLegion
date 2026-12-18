<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework;

use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Middleware\ApiProblemDetailsMiddleware;
use MonkeysLegion\Http\Emitter\SapiEmitter;
use MonkeysLegion\Http\Factory\ProblemResponseFactory;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Negotiation\ErrorNegotiation;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;

/**
 * Unified exception handler for MonkeysLegion v2.
 *
 * - Content-negotiates: RFC 9457 problem details or browser HTML
 * - Structured error logging
 * - Never leaks stack traces in production
 */
final class ExceptionHandler
{
    public function __construct(
        private readonly Container $container,
        private readonly Application $app,
    ) {}

    /**
     * Handle an uncaught exception and emit an error response.
     */
    public function handle(\Throwable $e, ?ServerRequestInterface $request = null): void
    {
        $this->log($e);
        $this->emitResponse($this->render($e, $request));
    }

    public function render(\Throwable $e, ?ServerRequestInterface $request = null): ResponseInterface
    {
        $status = $this->resolveStatusCode($e);
        $response = $this->prefersProblemJson($request)
            ? new ProblemResponseFactory()->createResponse(status: $status, detail: 'An unexpected error occurred.')
            : Response::html($this->buildHtmlBody($e, $status), $status);

        return $response->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('Cache-Control', 'no-store, no-cache, must-revalidate')
            ->withHeader('Vary', 'Accept');
    }

    /**
     * Log the exception with full context.
     */
    private function log(\Throwable $e): void
    {
        if (!$this->container->has(LoggerInterface::class)) {
            error_log(sprintf(
                '[MonkeysLegion] %s: %s in %s:%d',
                $e::class,
                $e->getMessage(),
                $e->getFile(),
                $e->getLine(),
            ));
            return;
        }

        /** @var LoggerInterface $logger */
        $logger = $this->container->get(LoggerInterface::class);

        $logger->error($e->getMessage(), [
            'exception' => $e::class,
            'file'      => $e->getFile(),
            'line'      => $e->getLine(),
            'trace'     => $this->app->debug ? $e->getTraceAsString() : '[redacted]',
        ]);
    }

    /**
     * Resolve the HTTP status code from the exception.
     */
    private function resolveStatusCode(\Throwable $e): int
    {
        try {
            $code = is_callable([$e, 'getStatusCode']) ? $e->getStatusCode() : $e->getCode();
        } catch (\Throwable) {
            return 500;
        }

        return is_int($code) && $code >= 400 && $code < 600 ? $code : 500;
    }

    private function emitResponse(ResponseInterface $response): void
    {
        if (!headers_sent()) {
            if ($this->container->has(SapiEmitter::class)) {
                /** @var SapiEmitter $emitter */
                $emitter = $this->container->get(SapiEmitter::class);
                $emitter->emit($response);
                return;
            }

            // Use the same status and headers even without a container emitter.
            http_response_code($response->getStatusCode());
            foreach ($response->getHeaders() as $name => $values) {
                header($name . ': ' . implode(', ', $values));
            }
        }

        echo (string) $response->getBody();
    }

    /**
     * Build a minimal HTML error body.
     */
    private function buildHtmlBody(\Throwable $e, int $statusCode): string
    {
        $title   = $this->app->debug ? htmlspecialchars($e::class, ENT_QUOTES, 'UTF-8') : 'Error';
        $message = $this->app->debug
            ? htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8')
            : 'An unexpected error occurred.';

        $debug = '';

        if ($this->app->debug) {
            $trace = htmlspecialchars($e->getTraceAsString(), ENT_QUOTES, 'UTF-8');
            $file  = htmlspecialchars($e->getFile(), ENT_QUOTES, 'UTF-8');
            $debug = <<<HTML
                <p><strong>File:</strong> {$file}:{$e->getLine()}</p>
                <pre style="background:#1a1a2e;color:#e94560;padding:16px;border-radius:8px;overflow-x:auto;font-size:13px;">{$trace}</pre>
            HTML;
        }

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>{$statusCode} — {$title}</title>
            <style>
                * { margin: 0; padding: 0; box-sizing: border-box; }
                body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f0f23; color: #e0e0e0; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 2rem; }
                .card { max-width: 720px; width: 100%; background: #16213e; border-radius: 12px; padding: 2.5rem; border: 1px solid #1a1a3e; }
                h1 { font-size: 3rem; color: #e94560; margin-bottom: 0.5rem; }
                h2 { font-size: 1.2rem; color: #a0a0b0; margin-bottom: 1.5rem; font-weight: 400; }
                p { margin-bottom: 1rem; line-height: 1.6; }
            </style>
        </head>
        <body>
            <div class="card">
                <h1>{$statusCode}</h1>
                <h2>{$title}</h2>
                <p>{$message}</p>
                {$debug}
            </div>
        </body>
        </html>
        HTML;
    }

    private function prefersProblemJson(?ServerRequestInterface $request): bool
    {
        if ($request !== null) {
            return ApiProblemDetailsMiddleware::matchesDefaultPath($request->getUri()->getPath())
                || ErrorNegotiation::forRequest($request);
        }

        // The SAPI request may not have been constructed yet. Do not resolve it again.
        $target = $_SERVER['REQUEST_URI'] ?? '';
        $path = is_string($target) ? explode('?', $target, 2)[0] : '';
        $accept = $_SERVER['HTTP_ACCEPT'] ?? '';

        return ApiProblemDetailsMiddleware::matchesDefaultPath($path)
            || (is_string($accept) && ErrorNegotiation::prefersProblemJson($accept));
    }
}

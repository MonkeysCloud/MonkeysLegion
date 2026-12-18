# Default HTTP exception responses

MonkeysLegion uses [RFC 9457 problem details](https://www.rfc-editor.org/rfc/rfc9457) for uncaught HTTP exceptions on API routes or when a client prefers JSON. For example, an unexpected server error returns HTTP `500`, `Content-Type: application/problem+json`, and:

```json
{
  "type": "about:blank",
  "title": "Internal Server Error",
  "status": 500,
  "detail": "An unexpected error occurred."
}
```

The body status matches the HTTP status. Default problem details do not expose exception messages, traces, file paths, or request URLs, even with debug enabled. Use server logs to diagnose failures. Keep debug off in production; HTML error pages can include diagnostics in debug mode.

## Marking API routes

Keep `MonkeysLegion\Http\Middleware\ErrorHandlerMiddleware` early in `middleware.global` to handle exceptions from the global pipeline. The framework marks `/api` and paths below `/api/` before that pipeline runs. `/apiary` and `/account?next=/api` are not API paths.

For a matched route outside that prefix, apply the built-in `api` middleware group:

```php
use MonkeysLegion\Router\Attributes\Middleware;
use MonkeysLegion\Router\Attributes\RoutePrefix;

#[RoutePrefix('/v3/widgets')]
#[Middleware('api')]
final class WidgetController
{
    // Route methods...
}
```

Programmatic routes can use `$router->group()->prefix('/v3')->middleware('api')->group($registerRoutes)`. Middleware listed in `routing.middleware_groups.api` is added to the built-in group; keep `api` route-scoped. For these matched routes, the group marks the PSR-7 request before handling exceptions from route middleware and controllers. Global middleware runs before route matching, so an exception there on a non-`/api` path still depends on `Accept` unless trusted application code has already marked the request. A client header or query parameter cannot set the API attribute.

## Client negotiation and migration

- Prefer `Accept: application/problem+json` for problem responses. `Accept: application/json` also opts in when JSON is preferred. Outside API routes, quality weights apply; an equally preferred explicit `text/html` wins, and a wildcard alone does not opt into JSON.
- API routes use problem details regardless of `Accept`. A JSON request body or `X-Requested-With` alone does not select the error format.
- Clients using the old kernel fallback's `error.status` or `error.message` should read top-level `status` and `detail` instead; use `title` for a short summary. Do not rely on `detail` for programmatic classification.
- This default handles **exceptions**. It does not rewrite returned responses, including successful JSON, intentional error responses, or the router's own 404/405 responses. Use `MonkeysLegion\Http\Factory\ProblemResponseFactory` for an application-defined problem response.

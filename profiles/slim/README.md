# MonkeysLegion slim profile

A small, stateless HTTP starting point built from published MonkeysLegion 2.x components. It uses attribute routing, the PSR-11 container, and a PSR-15 pipeline with security headers, request IDs, and non-debug error responses. It does not load the full `MonkeysLegion\Framework\Application`.

## Install

With PHP 8.4+ and Composer 2, copy this directory from a trusted framework checkout into a new project. From the framework repository root:

```bash
cp -R profiles/slim ../my-slim-app
cd ../my-slim-app
composer install
composer test
php -S 127.0.0.1:8080 -t public public/index.php
```

In another terminal, `curl -i http://127.0.0.1:8080/` returns `200` and `{"status":"ok"}`. The PHP built-in server is for local development only. In deployment, make `public/` the document root and route application requests to `public/index.php`. Commit the generated `composer.lock` in your app for reproducible installs.

This is a copyable Composer root project, not a separately published Packagist package. Only its component dependencies are downloaded by Composer. It needs no path repository, development dependency, database, or Redis to boot.

## Choose the right profile

- **Use this profile for new stateless services** that want explicit configuration in `bootstrap/app.php`. Add controllers under `app/Controller/` with `#[Route]` attributes. Install additional packages explicitly and wire their services and middleware there.
- **Use the full framework or a starter kit** if you want integrated MLC configuration and providers, CLI tooling, auth, sessions/CSRF, validation, persistence, templates, mail, queues, or the rest of the standard stack. Slim does not replace the full package in an existing app, and adding the full package to a slim app restores its dependency footprint.

Before exposing a service publicly, configure TLS, host/proxy trust, request size limits, and rate limits at the deployment boundary. Add authentication and authorization before serving protected resources; the starter route is deliberately public. Do not assume optional router middleware aliases from the full framework are registered here.

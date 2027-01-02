# MonkeysLegion Framework

[![Packagist](https://img.shields.io/packagist/v/monkeyscloud/monkeyslegion.svg)](https://packagist.org/packages/monkeyscloud/monkeyslegion)
[![PHP](https://img.shields.io/badge/php-8.4%2B-8892BF)](https://www.php.net/)

MonkeysLegion is a PHP 8.4+ framework for web applications and APIs. It provides attribute-based routes, a PSR-7/PSR-15 HTTP stack, a PSR-11 container, and environment-aware `.mlc` configuration. This repository owns framework bootstrapping and package integration; use a project template for a runnable application.

## Start a project

Use PHP 8.4+ and Composer 2. Enable the extensions Composer reports as required, including DOM and SimpleXML for the serializer.

```sh
composer create-project monkeyscloud/monkeyslegion-skeleton my-app
cd my-app
composer serve
```

Open [http://localhost:8000](http://localhost:8000). To add the framework package to an existing project, run `composer require monkeyscloud/monkeyslegion:^2.5`. Installing the package alone does not create application files or configure routes, persistence, or credentials.

| Starting point | Use it for |
| --- | --- |
| [Skeleton](https://github.com/MonkeysCloud/MonkeysLegion-Skeleton) | General-purpose web applications and APIs |
| [API Starter](https://github.com/MonkeysCloud/MonkeysLegion-Starter-Api) | JSON APIs with bearer-token authentication |
| [Inertia Starter](https://github.com/MonkeysCloud/MonkeysLegion-Starter-Inertia) | React and Vite with PHP routes and browser sessions |
| [Live Starter](https://github.com/MonkeysCloud/MonkeysLegion-Starter-Live) | Server-rendered account screens and an interactive Live demo |
| [Slim profile](profiles/slim/README.md) | A copyable stateless HTTP app without the full framework bootstrap |

## Framework 2.5

- Includes the injectable JSON, XML, and CSV serializer in both HTTP and CLI. The starter configs enable CSV formula escaping.
- Supports Amazon SQS as an opt-in queue store. Install `aws/aws-sdk-php` only if you use SQS.
- Supports opt-in SMS and push notifications. Queue and notification defaults are unchanged. Framework 2.5.1 preserves raw notification credentials in explicit `.mlc` environment references, including leading `+` and zeroes and inline JSON.
- The framework and templates are independently versioned. Check [Composer requirements](composer.json) for supported package ranges and use `composer show` or `composer.lock` for installed versions.

## Documentation

- [Versioned guide index (`llms.txt`)](https://monkeyscloud.github.io/MonkeysLegion-Skeleton/llms.txt): architecture, routing, templates, tests, and deployment. Pick the guide you need rather than loading the full bundle.
- [Problem Details and error responses](docs/problem-details.md)
- [Agent instructions](AGENTS.md) and [PHP coding standards](monkeyslegion_v2_code_standards.md)
- [Security reporting](SECURITY.md)

## Upgrading a deployed application

Back up persistent data and review the upgrade guide for your template. If you are crossing the 2.x security changes, check the following before deploying:

- Provision a unique `JWT_SECRET` of at least 32 random bytes on every instance before deploying. Rotate any previous placeholder or shared secret; `ml key:generate --jwt-only` generates a local JWT key without changing `APP_KEY`. Old credentials without a token type and type-specific audience are rejected. Plan to sign users in again, and advance token versions where supported if revoking other outstanding credentials.
- Configure authenticated Redis with `ext-redis` where framework authentication is used outside `local` or `testing`. Do not use an evicting or disposable Redis database for security state. If the optional WebAuthn package is installed, upgrade it alongside the framework to use shared single-use challenges.
- Drain trusted queue and scheduler work before switching all producers and consumers to signed records. Do not migrate records from compromised storage. If a signing key may have been exposed, rotate it deliberately and plan for data encrypted with the old key before rotating `APP_KEY`.
- Set explicit CORS origins and trusted reverse proxies. Configure those proxies to append their peer to `X-Forwarded-For`; other forwarding headers are no longer consulted by the framework HTTP resolver.

## Contributing

```sh
composer install
composer test
composer analyse
```

Set `ML_SKELETON_ROOT` to a compatible Skeleton checkout to exercise the stock configuration schema. Put fixes for behavior owned by another package in that package's repository, not in `vendor/`. See [AGENTS.md](AGENTS.md) for the framework test and release workflow.

License: MIT.

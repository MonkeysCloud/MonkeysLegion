# MonkeysLegion Framework — agent guide

This repository owns framework bootstrap and integration, not starter application code. Applications should use their own `AGENTS.md` and the [versioned guide index](https://monkeyscloud.github.io/MonkeysLegion-Skeleton/llms.txt).

## Find the owning layer

- Application bootstrap, lifecycle, and error handling: `src/Framework/` and `tests/Framework/`.
- MLC loading, strict schema, and service wiring: `src/Config/` and `tests/Config/`.
- For behavior owned by a Composer package, identify its real source and installed version with `composer show <package>` and the lock file. Make the fix in that package's repository; never ship edits to `vendor/` or a Composer path override.

## Rules for changes

- Use PHP 8.4+, strict types, and the existing PSR contracts. Preserve public APIs and existing HTTP/CLI behavior unless the task explicitly calls for a change.
- Keep optional dependencies lazy, avoid extra work on request or worker boot, and preserve config/container caching. Do not relax validation or security defaults to make tests pass.
- For a new setting, update the schema, add a regression at the owning layer, and check the relevant template. For shared wiring, exercise HTTP and CLI. Read the nearest test and use the installed package API, not a guessed signature.
- Keep secrets out of fixtures and logs. Report undisclosed security fixes privately and do not bypass CI or maintainer review.

## Verify

Run targeted PHPUnit with `--bootstrap tests/bootstrap.php`, then `composer test` and `composer analyse` for framework changes. Test both lowest and highest supported dependencies for Composer changes. For stock config schema coverage, set `ML_SKELETON_ROOT` to a compatible Skeleton checkout. Confirm package releases are installable from Packagist before raising downstream constraints.

<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;

$app = require dirname(__DIR__) . '/bootstrap/app.php';

function expect(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$components = array_values(array_filter(
    InstalledVersions::getInstalledPackages(),
    static fn (string $package): bool => str_starts_with($package, 'monkeyscloud/monkeyslegion')
        && $package !== InstalledVersions::getRootPackage()['name'],
));
sort($components);
expect($components === [
    'monkeyscloud/monkeyslegion-core',
    'monkeyscloud/monkeyslegion-di',
    'monkeyscloud/monkeyslegion-http',
    'monkeyscloud/monkeyslegion-router',
], 'The slim profile installed an unexpected set of MonkeysLegion components.');

foreach ([['GET', '/', 200], ['GET', '/missing', 404], ['POST', '/', 405]] as [$method, $path, $status]) {
    $response = $app->handle(new ServerRequest($method, new Uri('http://localhost' . $path), Stream::empty()));
    expect($response->getStatusCode() === $status, "Expected {$status} for {$method} {$path}.");
    expect($response->getHeaderLine('X-Content-Type-Options') === 'nosniff', 'Missing security headers.');
    expect($response->hasHeader('Content-Security-Policy'), 'Missing CSP.');
    expect($response->getHeaderLine('X-Request-Id') !== '', 'Missing request ID.');

    if ($status === 200) {
        expect(str_starts_with($response->getHeaderLine('Content-Type'), 'application/json'), 'Expected JSON.');
        expect(json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR) === ['status' => 'ok'], 'Unexpected JSON body.');
    }
}

fwrite(STDOUT, "Slim install and HTTP boot passed.\n");

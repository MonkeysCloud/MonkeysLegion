<?php

declare(strict_types=1);

use MonkeysLegion\Http\Emitter\SapiEmitter;
use MonkeysLegion\Http\Message\ServerRequest;

$app = require dirname(__DIR__) . '/bootstrap/app.php';

(new SapiEmitter())->emit($app->handle(ServerRequest::fromGlobals()));

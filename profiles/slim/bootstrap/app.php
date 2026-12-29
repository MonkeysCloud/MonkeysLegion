<?php

declare(strict_types=1);

use MonkeysLegion\DI\Container;
use MonkeysLegion\Http\Middleware\ErrorHandlerMiddleware;
use MonkeysLegion\Http\Middleware\RequestIdMiddleware;
use MonkeysLegion\Http\Middleware\SecurityHeadersMiddleware;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Router\ControllerScanner;
use MonkeysLegion\Router\Middleware\CallableHandlerAdapter;
use MonkeysLegion\Router\RouteCollection;
use MonkeysLegion\Router\Router;

require_once dirname(__DIR__) . '/vendor/autoload.php';

$container = new Container();
$router = new Router(new RouteCollection());
$router->setContainer($container);
(new ControllerScanner($router))->scan(dirname(__DIR__) . '/app/Controller');

return new MiddlewareDispatcher(
    [
        new SecurityHeadersMiddleware(),
        new RequestIdMiddleware(),
        new ErrorHandlerMiddleware(debug: false),
    ],
    new CallableHandlerAdapter($router->dispatch(...)),
);

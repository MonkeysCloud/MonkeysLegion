<?php

declare(strict_types=1);

namespace App\Controller;

use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Router\Attributes\Route;

final class HomeController
{
    #[Route(methods: 'GET', path: '/', name: 'home')]
    public function index(): Response
    {
        return Response::json(['status' => 'ok']);
    }
}

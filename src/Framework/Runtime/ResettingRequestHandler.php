<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework\Runtime;

use MonkeysLegion\Contracts\ResetInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Explicit sequential lifecycle for handlers whose response is fully materialized. */
final class ResettingRequestHandler implements RequestHandlerInterface
{
    /** @var list<ResetInterface> */
    private readonly array $services;
    private bool $active = false;
    private bool $retired = false;

    /** @param iterable<ResetInterface> $services Services in acquisition order. */
    public function __construct(private readonly RequestHandlerInterface $handler, iterable $services)
    {
        $unique = new \SplObjectStorage();
        $ordered = [];
        foreach ($services as $service) {
            if (!$service instanceof ResetInterface) {
                throw new \InvalidArgumentException('Expected a resettable service.');
            }
            if (!$unique->offsetExists($service)) {
                $unique->offsetSet($service);
                $ordered[] = $service;
            }
        }
        $this->services = array_reverse($ordered);
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if ($this->retired || $this->active) {
            throw new \LogicException('Request handler is retired or already processing a request.');
        }

        $this->active = true;
        $requestError = null;
        try {
            return $this->handler->handle($request);
        } catch (\Throwable $error) {
            $requestError = $error;
            throw $error;
        } finally {
            $errors = [];
            foreach ($this->services as $service) {
                try {
                    $service->reset();
                } catch (\Throwable $error) {
                    $errors[] = $error;
                }
            }
            $this->active = false;
            if ($errors !== []) {
                $this->retired = true;
                throw new ResetFailure($errors, $requestError);
            }
        }
    }
}

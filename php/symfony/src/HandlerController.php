<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Component\HttpFoundation\{Request,Response};
use Udibo\OAuth2\Bridge\HttpFoundationBridge;

/** @internal A container-bound endpoint with no request-dependent service lookup. */
final readonly class HandlerController
{
    public function __construct(private RequestHandlerInterface $handler, private HttpFoundationBridge $bridge) {}

    public function __invoke(#[\SensitiveParameter] Request $request): Response
    {
        return $this->bridge->handle($request, $this->handler);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Laravel;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Udibo\OAuth2\Bridge\HttpFoundationBridge;
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};

/** Require an access token and attach its verified context to the request. */
final readonly class ResourceMiddleware
{
    /** @param ResourceServer<*,*> $resource Application-owned token verifier. */
    public function __construct(private ResourceServer $resource, private HttpFoundationBridge $bridge) {}

    /**
     * Read the result from the request attributes under AuthenticatedContext::class.
     * @param \Closure(Request):Response $next
     */
    public function handle(#[\SensitiveParameter]Request $request, \Closure $next): Response
    {
        $request->attributes->remove(AuthenticatedContext::class);
        try {
            $message = $this->bridge->request($request);
        } catch (\InvalidArgumentException|\Symfony\Component\HttpFoundation\Exception\RequestExceptionInterface) {
            return new Response('', 400, ['Cache-Control' => 'no-store']);
        }
        try {
            $context = $this->resource->authenticate($message);
        } catch (\Throwable $error) {
            return $this->bridge->response($this->resource->refuse($error));
        } finally {
            // HttpFoundation owns the input resource shared by the PSR bridge.
            $message->getBody()->detach();
        }
        $request->attributes->set(AuthenticatedContext::class, $context);
        return $next($request);
    }
}

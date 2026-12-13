<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bridge;

use Psr\Http\Message\{ResponseFactoryInterface,ResponseInterface,ServerRequestFactoryInterface,ServerRequestInterface,StreamFactoryInterface,UploadedFileFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Bridge\PsrHttpMessage\Factory\{HttpFoundationFactory,PsrHttpFactory};
use Symfony\Component\HttpFoundation\{Request,Response};

/**
 * Convert Laravel or Symfony messages at a PSR-15 boundary.
 * Protocol fields come from the raw request target and body. Mount the
 * routes outside middleware that rewrites credentials or cookies.
 */
final readonly class HttpFoundationBridge
{
    private PsrHttpFactory $psr;
    private HttpFoundationFactory $foundation;

    /** Supply PSR-17 factories from the application's chosen implementation. */
    public function __construct(ServerRequestFactoryInterface&StreamFactoryInterface&UploadedFileFactoryInterface&ResponseFactoryInterface $factory)
    {
        if (!class_exists(PsrHttpFactory::class)) {
            throw new \LogicException('Install symfony/psr-http-message-bridge to handle HttpFoundation requests.');
        }
        $this->psr = new PsrHttpFactory($factory, $factory, $factory, $factory);
        $this->foundation = new HttpFoundationFactory();
    }

    /** Preserve raw form values and reject method overrides or dropped header fields. */
    public function request(#[\SensitiveParameter] Request $request): ServerRequestInterface
    {
        if ($request->getRealMethod() !== $request->getMethod()) {
            throw new \InvalidArgumentException('Method overrides are not supported on OAuth routes');
        }
        // The upstream bridge eagerly decodes JSON before the endpoint body limit.
        // Suppress that parsing on a private copy and restore the original field.
        $source = clone $request;
        $source->headers->remove('Content-Type');
        $message = $this->psr->createRequest($source);
        if ($request->headers->has('Content-Type')) {
            $values = $request->headers->all('Content-Type');
            if (count($values) !== 1 || $values[0] === null) {
                throw new \InvalidArgumentException('Expected one content type');
            }
            $message = $message->withHeader('Content-Type', $values[0]);
        }
        if ($message->getBody()->isSeekable()) {
            $message->getBody()->rewind();
        }
        foreach ($request->headers->all() as $name => $values) {
            if ($values !== [] && !$message->hasHeader($name)) {
                throw new \InvalidArgumentException('Invalid request header');
            }
        }
        $target = $request->getRequestUri();
        $query = explode('?', $target, 2)[1] ?? '';
        $uri = $message->getUri()->withQuery($query);
        return $message->withUri($uri, true)->withQueryParams([])->withParsedBody(null);
    }

    /** Convert BFF cookies into distinct HttpFoundation cookies by name, domain and path. */
    public function response(#[\SensitiveParameter] ResponseInterface $response): Response
    {
        $message = $response->withoutHeader('Set-Cookie');
        $reply = $this->foundation->createResponse($message);
        $reply->headers = new OAuthHeaders($message->getHeaders());
        if (!$message->hasHeader('Cache-Control')) {
            $reply->headers->remove('Cache-Control');
        }
        foreach ($response->getHeader('Set-Cookie') as $cookie) {
            $reply->headers->setCookie(OAuthCookie::fromString($cookie));
        }
        return $reply;
    }

    /** Dispatch one framework request through an application-owned PSR-15 handler. */
    public function handle(#[\SensitiveParameter] Request $request, RequestHandlerInterface $handler): Response
    {
        try {
            $message = $this->request($request);
        } catch (\InvalidArgumentException|\Symfony\Component\HttpFoundation\Exception\RequestExceptionInterface) {
            return new Response('', 400, ['Cache-Control' => 'no-store']);
        }
        return $this->response($handler->handle($message));
    }
}

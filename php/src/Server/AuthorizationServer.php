<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\{ResponseFactoryInterface,ResponseInterface,ServerRequestInterface,StreamFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\{ClientInterface,ErrorCode,OAuth2Error,UserInterface};
use Udibo\OAuth2\Resource\RequestAuthority;

/**
 * Router-free PSR-15 dispatcher or source of individual endpoint handlers.
 * @example examples/authorization-server.php
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class AuthorizationServer implements RequestHandlerInterface
{
    use RequestAuthority;

    private const DISCOVERY_CACHE = 'no-store';

    private const JWKS_CACHE = 'public, max-age=300';

    /**
     * Resolve services once per request or use fixed services.
     * @param ServerServices<TClient,TUser>|(\Closure(ServerRequestInterface):ServerServices<TClient,TUser>) $services
     */
    public function __construct(
        private ServerServices|\Closure $services,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private string $realm = 'Service',
        private int $maxRequestBodyBytes = 65536,
        private ?LoggerInterface $logger = null,
        private ?Endpoint $endpoint = null,
    ) {
        if ($maxRequestBodyBytes <= 0 || preg_match('/[^\x20-\x7e]/D', $realm) !== 0) {
            throw new \InvalidArgumentException('Expected a positive body limit and printable ASCII realm');
        }
    }

    /** Mount one endpoint in an application router. */
    public function endpoint(Endpoint $endpoint): RequestHandlerInterface
    {
        return new self($this->services, $this->responses, $this->streams, $this->realm, $this->maxRequestBodyBytes, $this->logger, $endpoint);
    }

    /** Dispatch a request, converting application exceptions only at this boundary. */
    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        try {
            $this->checkHostSpelling($request);
            $services = $this->services instanceof \Closure ? ($this->services)($request) : $this->services;
            $endpoint = $this->endpoint ?? self::route($services->endpoints, $request->getUri()->getPath());
            if (!in_array($request->getMethod(), $endpoint->methods(), true)) {
                return $this->responses->createResponse(405)->withHeader('Allow', implode(', ', $endpoint->methods()));
            }
            $flow = new Exchange($services, $request, $this->maxRequestBodyBytes, $this->logger);
            if ($endpoint === Endpoint::Authorization) {
                return $this->responses->createResponse(302)->withHeader('Location', $flow->authorize())->withHeader('Cache-Control', 'no-store');
            }
            if ($endpoint === Endpoint::EndSession) {
                $redirect = $flow->logout();
                $response = $this->responses->createResponse($redirect === null ? 200 : 302)->withHeader('Cache-Control', 'no-store');
                return $redirect === null ? $response : $response->withHeader('Location', $redirect);
            }
            if ($endpoint === Endpoint::UserInfo) {
                if ($services->keys === null) {
                    throw new OAuth2Error(ErrorCode::NotFound);
                }
                $url = parse_url($services->endpoints[Endpoint::UserInfo->value]);
                $origin = isset($url['scheme'],$url['host']) ? $url['scheme'] . '://' . $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '') : null;
                $resource = new \Udibo\OAuth2\Resource\ResourceServer(
                    $services->tokens,
                    $services->clock,
                    $this->responses,
                    $this->streams,
                    new \Udibo\OAuth2\Scope('openid'),
                    dpop: $services->dpop,
                    origin: $origin,
                    realm: $this->realm,
                );
                try {
                    $response = $resource->process($request, new UserInfo($services, $this->responses, $this->streams));
                } catch (\Throwable $failure) {
                    $response = $resource->refuse($failure);
                }
                return $response->getStatusCode() < 400 ? $response : $response->withoutHeader('Cache-Control')->withoutHeader('Pragma');
            }
            $answer = match ($endpoint) {
                Endpoint::DeviceAuthorization => $flow->device(),
                Endpoint::Token => $flow->token(),
                Endpoint::Introspection => $flow->inspect(false),
                Endpoint::Revocation => $flow->inspect(true),
                Endpoint::Metadata,Endpoint::OidcMetadata => $flow->metadata($endpoint === Endpoint::OidcMetadata),
                Endpoint::Jwks => ['keys' => $services->keys?->publicKeys() ?? throw new OAuth2Error(ErrorCode::NotFound)],
            };
            $response = $this->responses->createResponse()->withHeader('Cache-Control', $endpoint === Endpoint::Jwks ? self::JWKS_CACHE : self::DISCOVERY_CACHE);
            if (in_array($endpoint, [Endpoint::DeviceAuthorization,Endpoint::Token,Endpoint::Introspection,Endpoint::Revocation], true)) {
                $response = $response->withHeader('Pragma', 'no-cache');
            }
            if ($endpoint === Endpoint::Revocation) {
                return $response->withoutHeader('Cache-Control')->withoutHeader('Pragma');
            }
            return $response->withHeader('Content-Type', 'application/json;charset=UTF-8')->withBody($this->streams->createStream(json_encode((object) $answer, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
        } catch (\Throwable $caught) {
            $error = $caught instanceof BodyTooLarge ? new OAuth2Error(ErrorCode::InvalidRequest) : OAuth2Error::atBoundary($caught);
            if ($error->status >= 500) {
                $this->logger?->error('OAuth endpoint failed', ['cause' => $caught::class]);
            }
            $response = $error->toOAuthResponse($this->responses, $this->streams, $request->hasHeader('Authorization'), $this->realm);
            if ($caught instanceof BodyTooLarge) {
                return $response->withStatus(413);
            }
            if (($endpoint ?? null) === Endpoint::Token && $error->error === ErrorCode::AccessDenied) {
                return $response->withStatus(400);
            }
            return ($endpoint ?? null) === Endpoint::Authorization ? $response->withoutHeader('Cache-Control')->withoutHeader('Pragma') : $response;
        }
    }

    /** @param array<string,string> $urls */
    private static function route(array $urls, string $path): Endpoint
    {
        foreach ($urls as $key => $url) {
            if (parse_url($url, PHP_URL_PATH) === $path) {
                return Endpoint::from($key);
            }
        }
        throw new OAuth2Error(ErrorCode::NotFound);
    }
}

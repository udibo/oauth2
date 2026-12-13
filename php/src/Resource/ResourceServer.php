<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ServerRequestInterface,ResponseFactoryInterface,ResponseInterface,StreamFactoryInterface};
use Psr\Http\Server\{MiddlewareInterface,RequestHandlerInterface};
use Udibo\OAuth2\{ClientInterface,ErrorCode,Expiry,OAuth2Error,RequireConditions,Scope,Secret,Text,UserInterface};
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * PSR-15 middleware. Retrieve the result with $request->getAttribute(AuthenticatedContext::class).
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @example examples/resource.php
 */
final readonly class ResourceServer implements MiddlewareInterface
{
    use RequestAuthority;

    /**
     * Use a fixed external origin for proof verification, independent of forwarded or Host headers.
     * @param TokenReaderInterface<TClient,TUser>|(\Closure(ServerRequestInterface):ResourceContext<TClient,TUser>) $reader
     * @param (\Closure(Scope,Scope):bool)|null $satisfies Granted scope followed by required scope.
     */
    public function __construct(
        private TokenReaderInterface|\Closure $reader,
        private ClockInterface $clock,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private ?Scope $requiredScope = null,
        private ?\Closure $satisfies = null,
        private ?DpopVerifier $dpop = null,
        private ?string $origin = null,
        private string $realm = 'Service',
        private int $clockSkewSeconds = 0,
        private int $maxTokenBodyBytes = 16384,
        private bool $problemDetails = false,
        private ?\Psr\Log\LoggerInterface $logger = null,
    ) {
        if ($clockSkewSeconds < 0 || $maxTokenBodyBytes <= 0 || preg_match('/[^\x20-\x7e]/D', $realm) !== 0) {
            throw new \InvalidArgumentException('Invalid realm, clock skew or form size limit');
        }
        if ($reader instanceof \Closure) {
            if ($origin !== null) {
                throw new \InvalidArgumentException('Supply the origin through the resolver');
            }
        } elseif ($dpop !== null) {
            ResourceContext::checkOrigin($origin);
        }
    }

    /** Apply the configured policy only when both scopes contain names. */
    public function scopeSatisfies(?Scope $granted, Scope $required): bool
    {
        return $required->satisfiedBy($granted, $this->satisfies);
    }

    /**
     * Check scope with this server's policy. Authorization::hasScope uses literal containment.
     * @param AuthenticatedContext<TClient,TUser> $context
     */
    public function hasScope(AuthenticatedContext $context, Scope $required): bool
    {
        return $this->scopeSatisfies($context->token->scope, $required);
    }

    /** Refuse missing scope with a challenge naming the required scope. */
    public function assertScope(?Scope $granted, Scope $required): void
    {
        if (!$this->scopeSatisfies($granted, $required)) {
            throw new OAuth2Error(ErrorCode::InsufficientScope, 'insufficient scope', extensions: ['requiredScope' => (string) $required]);
        }
    }

    /**
     * Check scope first, then organization, account roles, organization roles and permissions.
     * @param AuthenticatedContext<TClient,TUser> $context
     */
    public function assertAuthorized(AuthenticatedContext $context, RequireConditions $conditions): void
    {
        if ($conditions->scope !== null) {
            $this->assertScope($context->token->scope, $conditions->scope);
        }
        $failure = $context->authorization->unmet($conditions);
        if ($failure !== null) {
            throw new OAuth2Error(ErrorCode::InsufficientPermissions, $failure->description());
        }
    }

    /** Authenticate and pass the verified context downstream. Application errors propagate unchanged. */
    public function process(#[\SensitiveParameter] ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $context = $this->authenticate($request);
        } catch (\Throwable $failure) {
            return $this->refuse($failure);
        }
        return $handler->handle($request->withAttribute(AuthenticatedContext::class, $context));
    }

    /** Render a refusal at a protected endpoint, including the registered challenge. */
    public function refuse(\Throwable $failure): ResponseInterface
    {
        $error = OAuth2Error::atBoundary($failure);
        if ($error->status >= 500) {
            $this->logger?->error('OAuth resource authentication failed', ['cause' => $failure::class]);
        }
        $response = $this->problemDetails ? $error->toResponse($this->responses, $this->streams) : $error->toOAuthResponse($this->responses, $this->streams);
        return in_array($error->status, [401,403], true) ? $response->withHeader('WWW-Authenticate', $this->challenge($error)) : $response;
    }

    /** @return AuthenticatedContext<TClient,TUser> Verified context or an OAuth2Error on refusal. */
    public function authenticate(#[\SensitiveParameter] ServerRequestInterface $request): AuthenticatedContext
    {
        $this->checkAuthority($request);
        [$bound,$raw] = $this->presented($request);
        if ($raw === '' || $raw === Secret::PLACEHOLDER) {
            throw new OAuth2Error(ErrorCode::InvalidToken);
        }
        $context = $this->reader instanceof \Closure ? ($this->reader)($request) : new ResourceContext($this->reader, $this->origin);
        if ($this->dpop !== null) {
            ResourceContext::checkOrigin($context->origin);
        }
        $token = $context->reader->getToken($raw);
        if ($token === null || Expiry::stored($token->accessTokenExpiresAt, $this->clock->now(), $this->clockSkewSeconds) || ($token->confirmation !== null) !== $bound) {
            throw new OAuth2Error(ErrorCode::InvalidToken);
        }
        if ($token->confirmation !== null) {
            $path = $request->getUri()->getPath();
            $target = $context->origin . ($path === '' ? '/' : $path);
            $proof = $request->getHeaderLine('DPoP');
            if ($proof === '' || $proof === Secret::PLACEHOLDER) {
                throw new OAuth2Error(ErrorCode::InvalidDpopProof, resourceChallenge: true);
            }
            try {
                $thumbprint = $this->dpop?->verify(new Secret($proof), $request->getMethod(), $target, new Secret($raw));
            } catch (OAuth2Error $error) {
                if ($error->upstream || $error->error !== ErrorCode::InvalidDpopProof) {
                    throw $error;
                }
                throw new OAuth2Error(ErrorCode::InvalidDpopProof, resourceChallenge: true);
            }
            if ($thumbprint === null || !hash_equals($token->confirmation->jkt, $thumbprint)) {
                throw new OAuth2Error(ErrorCode::InvalidDpopProof, resourceChallenge: true);
            }
        }
        if ($this->requiredScope !== null) {
            $this->assertScope($token->scope, $this->requiredScope);
        }
        return new AuthenticatedContext($token);
    }

    /** @return array{bool,string} */
    private function presented(#[\SensitiveParameter] ServerRequestInterface $request): array
    {
        if ($request->hasHeader('Authorization')) {
            if (preg_match('#^ *(Bearer|DPoP) +([a-z0-9._~+/-]+=*) *$#iD', $request->getHeaderLine('Authorization'), $match) === 1) {
                $bound = strcasecmp($match[1], 'DPoP') === 0;
                if (!$bound || $this->dpop !== null) {
                    return [$bound,$match[2]];
                }
            }
        } elseif ($request->getMethod() === 'POST' && strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'), 2)[0])) === 'application/x-www-form-urlencoded') {
            $stream = $request->getBody();
            if ($stream->isSeekable()) {
                $position = $stream->tell();
                try {
                    $stream->rewind();
                    $body = '';
                    while (!$stream->eof() && strlen($body) <= $this->maxTokenBodyBytes) {
                        $chunk = $stream->read(8192);
                        if ($chunk === '') {
                            break;
                        }
                        $body .= $chunk;
                    }
                    if ($stream->eof() && strlen($body) <= $this->maxTokenBodyBytes) {
                        $found = null;
                        foreach (Text::form($body) as [$name,$value]) {
                            if ($name === 'access_token') {
                                if ($found !== null) {
                                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                                }
                                $found = $value;
                            }
                        }
                        if ($found !== null) {
                            return [false,$found];
                        }
                    }
                } finally {
                    $stream->seek($position);
                }
            }
        }
        throw new OAuth2Error(ErrorCode::AccessDenied, 'authentication required');
    }

    private function challenge(OAuth2Error $error): string
    {
        $realm = 'realm="' . addcslashes($this->realm, '"\\') . '"';
        $parts = [];
        foreach ($this->dpop === null ? ['Bearer'] : ['Bearer','DPoP'] as $scheme) {
            $value = $scheme . ' ' . $realm . ($scheme === 'DPoP' ? ', algs="ES256"' : '');
            if ($error->error->metadata()[strtolower($scheme)]) {
                $value .= ', error="' . $error->error->value . '"';
                $description = preg_replace('/[^\x20-\x21\x23-\x5b\x5d-\x7e]/', '', $error->detail);
                if ($description !== null && $description !== '') {
                    $value .= ', error_description="' . $description . '"';
                }
            }
            $scope = $error->extensions()->requiredScope ?? (string) $this->requiredScope;
            if ($error->error === ErrorCode::InsufficientScope && is_string($scope) && preg_match('/^[\x20-\x21\x23-\x5b\x5d-\x7e]+$/D', $scope) === 1) {
                $value .= ', scope="' . $scope . '"';
            }
            $parts[] = $value;
        }
        return implode(', ', $parts);
    }
}

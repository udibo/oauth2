<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Udibo\HttpError\HttpError;

/** An OAuth exception with a registered code and a private diagnostic cause. */
final class OAuth2Error extends HttpError
{
    /** Code emitted on the wire. */
    public readonly ErrorCode $error;
    /** True for failures of an outbound exchange. */
    public readonly bool $upstream;

    /**
     * Create a local error. Use upstream() for client failures.
     * @param bool $resourceChallenge Use RFC 9449 status 401 for a resource DPoP challenge.
     * @param array<string,string|list<string>> $headers
     * @param array<array-key,mixed>|\stdClass $extensions
     */
    public function __construct(
        ErrorCode $error,
        ?string $message = null,
        ?string $errorUri = null,
        array $headers = [],
        array|\stdClass $extensions = [],
        ?\Throwable $previous = null,
        bool $upstream = false,
        bool $resourceChallenge = false,
        /** HTTP status of a permission check refusal. */
        public readonly ?int $upstreamStatus = null,
        /** Short error identifier returned by the permission endpoint. */
        public readonly ?string $upstreamCode = null,
        /** Numeric Retry-After, if unambiguous. */
        public readonly ?int $retryAfterSeconds = null,
    ) {
        if (!mb_check_encoding([$message ?? '', $errorUri ?? ''], 'UTF-8')) {
            throw new \InvalidArgumentException('Invalid OAuth error text');
        }
        $this->error = $error;
        $this->upstream = $upstream;
        $meta = $error->metadata();
        $fields = ['error' => $error->value];
        if ($errorUri !== null && $errorUri !== '') {
            $fields['error_uri'] = $errorUri;
        }
        $members = (array) $extensions;
        unset($members['error_uri'], $members['error_description']);
        $allowed = array_flip([...$meta['headers'], 'cache-control', 'pragma', 'www-authenticate']);
        parent::__construct(
            status: $resourceChallenge && in_array($error, [ErrorCode::InvalidDpopProof,ErrorCode::UseDpopNonce], true) ? 401 : $meta['status'],
            message: $message,
            title: $meta['title'],
            type: $errorUri,
            headers: array_intersect_key(array_change_key_case($headers), $allowed),
            extensions: $fields + $members,
            previous: $previous,
        );
    }

    /** Mark an outbound exchange failure. It must never be relayed by a handler. */
    public static function upstream(
        ErrorCode $error,
        ?string $message = null,
        ?\Throwable $previous = null,
        ?int $upstreamStatus = null,
        ?string $upstreamCode = null,
        ?int $retryAfterSeconds = null,
    ): self {
        return new self(
            $error,
            $message,
            previous: $previous,
            upstream: true,
            upstreamStatus: $upstreamStatus,
            upstreamCode: $upstreamCode,
            retryAfterSeconds: $retryAfterSeconds,
        );
    }

    /** Inspect only the outer exception at an endpoint boundary. */
    public static function atBoundary(\Throwable $caught): self
    {
        return $caught instanceof self && !$caught->upstream ? $caught : new self(ErrorCode::ServerError, previous: $caught);
    }

    /** Render an RFC 6749 JSON error at a client-authenticated endpoint. */
    public function toOAuthResponse(ResponseFactoryInterface $responses, StreamFactoryInterface $streams, bool $authorizationHeader = false, string $realm = 'Service'): ResponseInterface
    {
        $error = self::atBoundary($this);
        $fields = ['error' => $error->error->value, 'error_description' => $error->detail];
        if ($error->type !== null) {
            $fields['error_uri'] = $error->type;
        }
        $response = $error->toResponse($responses, $streams)
            ->withHeader('Content-Type', 'application/json;charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Pragma', 'no-cache');
        if ($authorizationHeader && $error->status === 401) {
            $response = $response->withHeader('WWW-Authenticate', 'Basic realm="' . addcslashes($realm, '"\\') . '"');
        }
        return $response->withBody($streams->createStream(json_encode($fields, JSON_THROW_ON_ERROR)));
    }

    /** Apply the upstream boundary even when a framework serializes the exception directly. */
    public function jsonSerialize(): \stdClass
    {
        return $this->upstream ? self::atBoundary($this)->jsonSerialize() : parent::jsonSerialize();
    }

    /** Render RFC 9457 Problem Details after applying the same upstream boundary. */
    public function toResponse(ResponseFactoryInterface $responses, StreamFactoryInterface $streams): ResponseInterface
    {
        return $this->upstream ? self::atBoundary($this)->toResponse($responses, $streams) : parent::toResponse($responses, $streams);
    }
}

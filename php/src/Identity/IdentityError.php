<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** A typed identity failure. Only the error code belongs in the response body. */
final class IdentityError extends \RuntimeException
{
    /** Keep diagnostic text and the cause at the handler boundary. */
    public function __construct(
        /** Machine-readable identity failure. */
        public readonly IdentityErrorCode $error,
        ?string $message = null,
        /** Optional retry delay for rate limiting in milliseconds. */
        public readonly ?int $retryAfterMs = null,
        ?\Throwable $previous = null,
    ) {
        if ($error === IdentityErrorCode::RateLimited ? ($retryAfterMs ?? 0) <= 0 : $retryAfterMs !== null) {
            throw new \InvalidArgumentException('Only rate_limited requires a positive retry delay');
        }
        parent::__construct($message ?? $error->value, $error->status(), $previous);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** A classified provider failure with no raw upstream text or credentials. */
final class ExternalAuthError extends \RuntimeException
{
    private const MAX_CHARS = 200;

    /** Mark responses that originated at the remote provider. */
    public function __construct(
        /** Provider configuration identifier. */
        public readonly string $provider,
        /** Machine-readable reason for refusal. */
        public readonly ExternalAuthErrorCode $error,
        /** Whether the failure arose while contacting or validating an upstream service. */
        public readonly bool $upstream = false,
        ?string $message = null,
    ) {
        $detail = $message ?? match ($error) {
            ExternalAuthErrorCode::Configuration => 'Check the provider endpoints, callback URI and sign-in configuration.',
            ExternalAuthErrorCode::InvalidCallback => 'Invalid callback. Check the configured issuer and restart sign-in.',
            ExternalAuthErrorCode::StateMismatch => 'The callback does not belong to this session. Restart sign-in.',
            ExternalAuthErrorCode::TransientExpired => 'The sign-in window expired. Restart sign-in.',
            ExternalAuthErrorCode::NonceMismatch => 'The ID token is not bound to this sign-in. Restart sign-in.',
            ExternalAuthErrorCode::ProviderError => 'The provider refused sign-in or returned an invalid response.',
        };
        parent::__construct('[' . self::safe($provider) . '] ' . self::safe($detail));
    }
    private static function safe(string $text): string
    {
        $clean = preg_replace('/\p{Cc}+/u', ' ', $text) ?? '';
        return mb_substr(trim($clean), 0, self::MAX_CHARS, 'UTF-8');
    }
}

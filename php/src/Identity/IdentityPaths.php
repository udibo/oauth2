<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Paths relative to the configured identity prefix. */
final readonly class IdentityPaths
{
    /** Each path starts with a slash and excludes query and fragment syntax. */
    public function __construct(
        /** Register a user. */
        public string $signUp = '/signup',
        /** Check a password. */
        public string $signIn = '/signin',
        /** Request a reset message. */
        public string $requestPasswordReset = '/password/reset-request',
        /** Submit a replacement password. */
        public string $resetPassword = '/password/reset',
        /** Verify the current mailbox. */
        public string $verifyEmail = '/email/verify',
    ) {
        foreach ([$signUp,$signIn,$requestPasswordReset,$resetPassword,$verifyEmail] as $path) {
            self::check($path);
        }
    }
    /** @internal */
    public static function check(string $path): void
    {
        if (preg_match("#^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$#D", $path) !== 1) {
            throw new \InvalidArgumentException('Invalid identity route');
        }
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Browser nonce and public digest for a sign-in link. */
final readonly class SignInLinkBinding
{
    /** Query parameter for the digest. */
    public const string PARAM = 'binding';
    private function __construct(
        /** Retain in the requesting browser only. */
        #[\SensitiveParameter]
        public Secret $nonce,
        /** Public challenge carried by the link. */
        public string $binding,
    ) {}
    private static function digest(#[\SensitiveParameter] Secret $nonce): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $nonce->expose(), true)), '+/', '-_'), '=');
    }
    private static function valid(#[\SensitiveParameter] Secret $nonce): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{43}$/D', $nonce->expose()) === 1;
    }
    /** Reuse a well-formed nonce or mint a new 256-bit value. */
    public static function create(#[\SensitiveParameter] ?Secret $nonce = null, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): self
    {
        if ($nonce === null || !self::valid($nonce)) {
            $nonce = new Secret(rtrim(strtr(base64_encode((new \Random\Randomizer($engine))->getBytes(32)), '+/', '-_'), '='));
        }
        return new self($nonce, self::digest($nonce));
    }
    /** Compare the browser proof with the stored challenge in constant time. */
    public static function verify(#[\SensitiveParameter] ?Secret $nonce, ?string $binding): bool
    {
        return $nonce !== null && $binding !== null && self::valid($nonce) && hash_equals(self::digest($nonce), $binding);
    }
}

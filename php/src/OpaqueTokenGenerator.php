<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Issue independent UUIDv4 credentials with the operating system's secure RNG.
 * @implements TokenGeneratorInterface<ClientInterface,UserInterface>
 */
final readonly class OpaqueTokenGenerator implements TokenGeneratorInterface
{
    private \Random\Randomizer $random;

    /** Use an instance-owned secure engine for issuance. */
    public function __construct(\Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $this->random = new \Random\Randomizer($engine);
    }

    /** Generate a fresh opaque access credential. */
    public function generateAccessToken(AccessTokenRequest $request): Secret
    {
        return $this->token();
    }

    /** Generate a fresh opaque refresh credential. */
    public function generateRefreshToken(RefreshTokenRequest $request): Secret
    {
        return $this->token();
    }

    private function token(): Secret
    {
        $bytes = $this->random->getBytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 15) | 64);
        $bytes[8] = chr((ord($bytes[8]) & 63) | 128);
        return new Secret(sprintf('%s%s-%s-%s-%s-%s%s%s', ...str_split(bin2hex($bytes), 4)));
    }
}

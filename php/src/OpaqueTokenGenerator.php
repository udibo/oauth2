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
        return Store\OpaqueCredential::generate($this->random);
    }

    /** Generate a fresh opaque refresh credential. */
    public function generateRefreshToken(RefreshTokenRequest $request): Secret
    {
        return Store\OpaqueCredential::generate($this->random);
    }

}

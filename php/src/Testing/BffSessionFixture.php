<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Bff\{SessionData,SessionStoreInterface};
use Udibo\OAuth2\Client\TokenBundle;
use Udibo\OAuth2\{Secret,Scope,ClientInterface,UserInterface,Token};
use Udibo\OAuth2\Store\TokenStoreInterface;

/** A browser session seeded directly in a BFF session store for application tests. */
final class BffSessionFixture
{
    /** Seed a session and retain the opaque cookie value for a test browser. */
    public function __construct(private readonly SessionStoreInterface $store, private readonly ClockInterface $clock, #[\SensitiveParameter] ?TokenBundle $tokens = null, ?\stdClass $user = null, ?string $issuer = null, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $now = $clock->now();
        $tokens ??= new TokenBundle(\Udibo\OAuth2\Store\OpaqueCredential::generate(new \Random\Randomizer($engine)), 'Bearer', $now->add(new \DateInterval('PT1H')));
        $this->session = new SessionData($tokens, $now, $now, $user, $issuer);
        $this->cookie = $store->create($this->session);
    }
    /** Session facts and credentials at the instant of sign-in. */
    public readonly SessionData $session;
    /** Insert this value into the configured BFF session cookie. */
    private Secret $cookie;

    /** Read the current session cookie, including a replacement after an update. */
    public function cookie(): Secret
    {
        return $this->cookie;
    }

    /** Read through the session store, including expiry and revocation checks. */
    public function read(): ?SessionData
    {
        return $this->store->read($this->cookie->expose());
    }

    /** Expire the session's access token to exercise the refresh path. */
    public function forceTokenExpiry(?\DateTimeImmutable $expiredAt = null): Secret
    {
        $session = $this->read() ?? throw new \LogicException('The test session has ended');
        $t = $session->tokens;
        $now = $this->clock->now();
        $bundle = new TokenBundle($t->accessToken, $t->tokenType, $expiredAt ?? $now, $t->scope, $t->refreshToken, $t->idToken, $t->subject, $t->providerSession);
        return $this->cookie = $this->store->update($this->cookie->expose(), new SessionData($bundle, $session->createdAt, $now, $session->user, $session->issuer));
    }

    /**
     * Register the session credential in an API's token store.
     * @template C of ClientInterface
     * @template U of UserInterface
     * @param TokenStoreInterface<C,U> $tokens
     * @param C $client
     * @param U|null $user
     */
    public static function authenticated(SessionStoreInterface $store, ClockInterface $clock, TokenStoreInterface $tokens, ClientInterface $client, ?UserInterface $user = null, ?Scope $scope = null, int $accessTokenLifetimeSeconds = 3600, ?\stdClass $claims = null, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): self
    {
        if ($accessTokenLifetimeSeconds <= 0) {
            throw new \InvalidArgumentException('Expected a positive lifetime');
        }
        $expires = $clock->now()->add(new \DateInterval("PT{$accessTokenLifetimeSeconds}S"));
        $token = $tokens->save(new Token(\Udibo\OAuth2\Store\OpaqueCredential::generate(new \Random\Randomizer($engine)), $client, $user, $expires, $scope));
        return new self($store, $clock, new TokenBundle($token->accessToken, 'Bearer', $expires, $scope === null ? null : (string) $scope), $claims);
    }
}

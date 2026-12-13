<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{TokenFlowStoreInterface,TokenFlowRecord,Database};

/** Digest-only, purpose-bound credentials with atomic single-use claims. */
final readonly class TokenFlowService
{
    private \Random\Randomizer $random;
    /** Use a shared store for links redeemed across workers. */
    public function __construct(private TokenFlowStoreInterface $store, private ClockInterface $clock, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $this->random = new \Random\Randomizer($engine);
    }
    /** Issue a link. Replacement invalidates older pending links in the same write. */
    public function create(TokenPurpose|string $purpose, string $subject, int $ttlMs, #[\SensitiveParameter] ?\stdClass $data = null, bool $invalidateExisting = false): CreatedToken
    {
        $now = $this->clock->now();
        if ($ttlMs < 1 || Database::ms($now) > PHP_INT_MAX - $ttlMs) {
            throw new \InvalidArgumentException('Invalid link lifetime');
        }
        $expires = Database::instant(Database::ms($now) + $ttlMs);
        $token = new Secret(rtrim(strtr(base64_encode($this->random->getBytes(32)), '+/', '-_'), '='));
        $record = new TokenFlowRecord(hash('sha256', $token->expose()), is_string($purpose) ? $purpose : $purpose->value, $subject, $expires, $now, $data);
        if ($invalidateExisting) {
            $this->store->replacePending($record);
        } else {
            $this->store->save($record);
        }
        return new CreatedToken($token, $expires);
    }
    /** Remove pending credentials for one subject and purpose. */
    public function invalidate(TokenPurpose|string $purpose, string $subject): void
    {
        $this->store->deleteBySubject(is_string($purpose) ? $purpose : $purpose->value, $subject);
    }
    /** Check a credential without claiming it, retaining the refusal reason. */
    public function inspect(TokenPurpose|string $purpose, #[\SensitiveParameter] Secret $token): ResolvedToken|TokenRefusal
    {
        if ($token->expose() === '') {
            return TokenRefusal::Invalid;
        }
        $hash = hash('sha256', $token->expose());
        $record = $this->store->get($hash);
        if ($record === null || !hash_equals($record->tokenHash, $hash) || $record->purpose !== (is_string($purpose) ? $purpose : $purpose->value)) {
            return TokenRefusal::Invalid;
        }
        if ($record->consumedAt !== null) {
            return TokenRefusal::Consumed;
        }
        if ($record->expiresAt <= $this->clock->now()) {
            return TokenRefusal::Expired;
        }
        return new ResolvedToken($record->subject, $record->data());
    }
    /** Return the binding only for an active credential. */
    public function validate(TokenPurpose|string $purpose, #[\SensitiveParameter] Secret $token): ?ResolvedToken
    {
        $result = $this->inspect($purpose, $token);
        return $result instanceof ResolvedToken ? $result : null;
    }
    /** Only the process that wins the atomic claim receives the subject. */
    public function consume(TokenPurpose|string $purpose, #[\SensitiveParameter] Secret $token): ?ResolvedToken
    {
        $binding = $this->validate($purpose, $token);
        if ($binding === null || !$this->store->markConsumed(hash('sha256', $token->expose()), $this->clock->now())) {
            return null;
        }
        return $binding;
    }
}

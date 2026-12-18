<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Store\{OtpStoreInterface,OtpRecord,Database,OpaqueCredential};
use Psr\Clock\ClockInterface;

/** Mailbox and purpose-bound codes with atomic attempt counting. */
final readonly class EmailOtpService
{
    /** UUIDv4 ids cannot equal the nil UUID used to equalize a missing-record attempt. */
    private const string DUMMY_ATTEMPT_ID = '00000000-0000-0000-0000-000000000000';
    private \Random\Randomizer $random;
    /** Use a shared store and limiter in multi-worker applications. */
    public function __construct(private OtpStoreInterface $store, private ClockInterface $clock, private int $digits = 6, private int $ttlMs = 600000, private int $maxAttempts = 5, private ?RateLimiterInterface $rateLimiter = null, private ProtectionMode $protectionMode = ProtectionMode::Enforce, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(), private ?\Psr\Log\LoggerInterface $logger = null)
    {
        if ($digits < 1 || $digits > 64 || $ttlMs < 1 || $maxAttempts < 1) {
            throw new \InvalidArgumentException('Invalid email code settings');
        }
        $this->random = new \Random\Randomizer($engine);
    }
    /** A common key for sending and checking a code. */
    public static function rateKey(string $purpose, string $email): string
    {
        return 'otp:' . $purpose . ':' . Text::emailKey($email);
    }
    private static function digest(string $email, string $purpose, #[\SensitiveParameter] string $code): Secret
    {
        return new Secret(hash('sha256', $purpose . "\n" . $email . "\n" . $code));
    }
    /**
     * Issue a code. A throwing callback can invalidate its own delivery by ID.
     * @param \Closure(Secret,\DateTimeImmutable,string):void $onDeliver
     * @param ?string $subject Immutable account ID, or null for a purpose-generic code.
     */
    public function request(string $email, string $purpose, \Closure $onDeliver, ?string $subject = null): RequestedOtp
    {
        $email = Text::emailKey($email);
        if ($this->rateLimiter !== null) {
            try {
                $decision = $this->rateLimiter->check(self::rateKey($purpose, $email));
            } catch (IdentityError $e) {
                throw $e;
            } catch (\Throwable $e) {
                if ($this->protectionMode === ProtectionMode::Enforce) {
                    throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: 1000, previous: $e);
                }
                try {
                    $this->logger?->error('Email code limiter unavailable');
                } catch (\Throwable) {
                    // A reporting error cannot change log-only behavior.
                }
                $decision = null;
            }
            if ($decision !== null && !$decision->allowed && $this->protectionMode === ProtectionMode::Enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: max(1, $decision->retryAfterMs));
            }
        }
        $this->store->invalidate($email, $purpose);
        $code = '';
        for ($i = 0;$i < $this->digits;$i++) {
            $code .= (string) $this->random->getInt(0, 9);
        }
        $now = $this->clock->now();
        if (Database::ms($now) > PHP_INT_MAX - $this->ttlMs) {
            throw new \InvalidArgumentException('Invalid code lifetime');
        }
        $expires = Database::instant(Database::ms($now) + $this->ttlMs);
        $id = OpaqueCredential::generate($this->random)->expose();
        $this->store->create(new OtpRecord($id, $email, $purpose, self::digest($email, $purpose, $code), $expires, 0, $this->maxAttempts, $now, $subject));
        $onDeliver(new Secret($code), $expires, $id);
        return new RequestedOtp($id, $expires);
    }
    /** Retire active codes for one purpose and mailbox. */
    public function invalidate(string $email, string $purpose): void
    {
        $this->store->invalidate(Text::emailKey($email), $purpose);
    }
    /** Withdraw only the delivery that failed. */
    public function invalidateCode(string $id): void
    {
        $this->store->invalidateById($id);
    }
    /** Refuse a code issued for another subject, charge an attempt before comparing digits, and claim the record atomically. */
    public function verify(string $email, string $purpose, #[\SensitiveParameter] Secret $code, ?string $subject = null): VerifyOtpResult
    {
        $email = Text::emailKey($email);
        $digits = Text::withoutWhitespace($code->expose());
        $hash = self::digest($email, $purpose, $digits);
        $record = $this->store->findActive($email, $purpose);
        if ($record === null || $record->subject !== $subject) {
            $this->store->recordAttempt(self::DUMMY_ATTEMPT_ID);
            $hash->matches($hash->expose());
            return VerifyOtpResult::Invalid;
        }
        if ($record->expiresAt <= $this->clock->now()) {
            return VerifyOtpResult::Expired;
        }
        $attempt = $this->store->recordAttempt($record->id);
        if ($attempt < 1) {
            return VerifyOtpResult::Invalid;
        }
        if ($attempt <= $record->maxAttempts && $record->codeHash->matches($hash->expose()) && $digits !== '') {
            return $this->store->consume($record->id) ? VerifyOtpResult::Success : VerifyOtpResult::Invalid;
        }
        if ($attempt >= $record->maxAttempts) {
            $this->store->invalidate($email, $purpose);
            return VerifyOtpResult::Locked;
        }
        return VerifyOtpResult::Invalid;
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Log\LoggerInterface;
use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Store\IdentityUserStoreInterface;

/**
 * Register accounts and check passwords before granting a session.
 * @template TUser of IdentityUserInterface
 */
final readonly class IdentityService
{
    /**
     * Supply shared stores for every protection that spans requests.
     * @param null|\Closure(DeliveryMessage):void $delivery
     * @param IdentityUserStoreInterface<TUser> $users
     * @param null|\Closure(IdentityEvent):void $onEvent
     * @param null|\Closure(string,Secret):?TUser $resolveUnknownIdentifier
     * @param null|\Closure(string):string $normalizeIdentifier
     * @param null|\Closure(int):void $sleep Delay in milliseconds.
     */
    public function __construct(
        private IdentityUserStoreInterface $users,
        private PasswordHasherInterface $passwords = new Pbkdf2PasswordHasher(),
        private ?RateLimiterInterface $signInLimiter = null,
        private ?AccountLockoutInterface $lockout = null,
        private ProtectionMode $protectionMode = ProtectionMode::Enforce,
        private int $failedSignInFloorMs = 250,
        private ?\Closure $onEvent = null,
        private ?\Closure $resolveUnknownIdentifier = null,
        private ?\Closure $normalizeIdentifier = null,
        private ?\Closure $sleep = null,
        private PasswordPolicy $passwordPolicy = new PasswordPolicy(),
        private ?LoggerInterface $logger = null,
        private ?TokenFlowService $tokens = null,
        private ?\Closure $delivery = null,
        private RateLimiterInterface $mailLimiter = new DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()),
        private IdentityTtl $ttl = new IdentityTtl(),
        private ?RevocableSessionServiceInterface $sessions = null,
        private ?\Udibo\OAuth2\Store\OtpStoreInterface $otpStore = null,
        private IdentityRateLimiters $rateLimiters = new IdentityRateLimiters(),
        private ?string $baseUrl = null,
    ) {
        if ($failedSignInFloorMs < 0 || $failedSignInFloorMs > intdiv(PHP_INT_MAX, 1000)) {
            throw new \InvalidArgumentException('Invalid sign-in floor');
        }
    }
    /**
     * Apply the password policy and register a new account.
     * @param array<string,mixed> $profile
     * @return TUser
     */
    public function signUp(array $profile, #[\SensitiveParameter] Secret $password): IdentityUserInterface
    {
        $this->passwordPolicy->assertValid($password);
        $user = $this->users->create($profile, $this->passwords->hash($password));
        $this->emit(new IdentityEvent(IdentityEventType::SignUp, $user->id()));
        return $user;
    }
    private function canonical(string $identifier): string
    {
        $key = Text::trim($identifier);
        return $this->normalizeIdentifier === null ? $key : Text::trim(($this->normalizeIdentifier)($key));
    }
    private function key(string $identifier): string
    {
        return 'signin:' . ($this->normalizeIdentifier === null ? mb_strtolower($identifier, 'UTF-8') : $identifier);
    }
    /** Clear the identifier budget after an independent proof of ownership. */
    public function resetSignInThrottle(string $identifier): void
    {
        $this->signInLimiter?->reset($this->key($this->canonical($identifier)));
    }
    private function throttle(?RateLimiterInterface $limiter, string $key, IdentityEventType $event, ?string $identifier = null, ?string $email = null, ?string $userId = null): void
    {
        if ($limiter === null) {
            return;
        }
        try {
            $decision = $limiter->check($key);
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable $error) {
            if ($this->protectionMode === ProtectionMode::Enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: 1000, previous: $error);
            }
            $this->log('Identity limiter unavailable');
            return;
        }
        if (!$decision->allowed) {
            $delay = max(1, $decision->retryAfterMs);
            $this->emit(new IdentityEvent($event, $userId, identifier: $identifier, email: $email, enforced: $this->protectionMode === ProtectionMode::Enforce, retryAfterMs: $delay));
            if ($this->protectionMode === ProtectionMode::Enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: $delay);
            }
        }
    }
    /**
     * Authenticate or return null after the failed sign-in floor. Storage errors propagate.
     * @return TUser|null
     */
    public function signIn(string $identifier, #[\SensitiveParameter] Secret $password): ?IdentityUserInterface
    {
        $start = hrtime(true);
        $identifier = $this->canonical($identifier);
        $this->throttle($this->signInLimiter, $this->key($identifier), IdentityEventType::SignInRateLimited, $identifier);
        $user = $identifier === '' ? null : $this->users->findByIdentifier($identifier);
        $accepted = $user === null ? $this->resolve($identifier, $password) : ($this->check($user->id(), $identifier, $password) ? $user : null);
        if ($accepted === null) {
            $this->hold($start);
            return null;
        }
        $this->signInLimiter?->reset($this->key($identifier));
        $this->lockout?->reset($accepted->id());
        $this->emit(new IdentityEvent(IdentityEventType::SignInSucceeded, $accepted->id(), $identifier));
        return $accepted;
    }
    private function blocked(string $id, string $identifier): bool
    {
        $this->emit(new IdentityEvent(IdentityEventType::SignInLocked, $id, $identifier, enforced: $this->protectionMode === ProtectionMode::Enforce));
        return $this->protectionMode === ProtectionMode::Enforce;
    }
    private function equalize(#[\SensitiveParameter] Secret $password): void
    {
        $this->passwords->hash($password->expose() === '' ? new Secret('timing padding') : $password);
    }
    /** @return TUser|null */
    private function resolve(string $identifier, #[\SensitiveParameter] Secret $password): ?IdentityUserInterface
    {
        $reason = SignInFailureReason::UnknownIdentifier;
        $candidate = null;
        if ($identifier !== '' && $this->resolveUnknownIdentifier !== null && $password->expose() !== '') {
            try {
                $candidate = ($this->resolveUnknownIdentifier)($identifier, $password);
            } catch (PasswordNotCheckedException) {
                $reason = SignInFailureReason::NotChecked;
            } catch (\Throwable) {
                $this->log('Identity resolver unavailable');
            }
        }
        if ($candidate !== null) {
            $user = $this->users->findByIdentifier($identifier);
            if ($user !== null && $user->id() === $candidate->id()) {
                $credential = $this->users->getCredential($user->id());
                if ($credential !== null && $this->passwords->verify($password, $credential)) {
                    if ($this->lockout?->status($user->id())->locked === true && $this->blocked($user->id(), $identifier)) {
                        $this->equalize($password);
                        return null;
                    }
                    return $user;
                }
            }
        }
        $this->equalize($password);
        $this->emit(new IdentityEvent(IdentityEventType::SignInFailed, identifier: $identifier, reason: $reason));
        return null;
    }
    private function check(string $id, string $identifier, #[\SensitiveParameter] Secret $password): bool
    {
        $reported = $this->lockout?->status($id)->locked === true;
        if ($reported && $this->blocked($id, $identifier)) {
            $this->equalize($password);
            return false;
        }
        $credential = $this->users->getCredential($id);
        if ($credential === null) {
            $this->equalize($password);
            $this->emit(new IdentityEvent(IdentityEventType::SignInFailed, $id, $identifier, SignInFailureReason::NoPassword));
            return false;
        }
        $attempt = $this->lockout?->reserveAttempt($id);
        if ($attempt !== null && $attempt->locked && !$attempt->justLocked && !$reported && $this->blocked($id, $identifier)) {
            $this->lockout->releaseAttempt($id);
            $this->equalize($password);
            return false;
        }
        $accepted = false;
        try {
            $accepted = $this->passwords->verify($password, $credential) && $password->expose() !== '' && $this->upgrade($id, $password, $credential);
            if (!$accepted) {
                $this->emit(new IdentityEvent(IdentityEventType::SignInFailed, $id, $identifier, SignInFailureReason::WrongPassword));
            }
            return $accepted;
        } finally {
            if (!$accepted && $attempt?->justLocked === true) {
                $this->emit(new IdentityEvent(IdentityEventType::Lockout, $id, $identifier, enforced: $this->protectionMode === ProtectionMode::Enforce, lockout: $attempt));
            }
        }
    }
    private function upgrade(string $id, #[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        if (!$this->passwords->needsRehash($credential)) {
            return true;
        }
        try {
            if ($this->users->replaceCredential($id, $credential, $this->passwords->hash($password))) {
                return true;
            }
        } catch (\Throwable) {
            $this->log('Password rehash unavailable');
            return true;
        }
        $latest = $this->users->getCredential($id);
        return $latest !== null && $this->passwords->verify($password, $latest);
    }
    private function log(string $message): void
    {
        try {
            $this->logger?->error($message);
        } catch (\Throwable) {
            // Diagnostics must never change a committed outcome.
        }
    }
    private function emit(IdentityEvent $event): void
    {
        if ($this->onEvent !== null) {
            try {
                ($this->onEvent)($event);
            } catch (\Throwable) {
                $this->log('Identity notification failed');
            }
        }
    }
    private function hold(int $start): void
    {
        while (($wait = $this->failedSignInFloorMs - intdiv(hrtime(true) - $start, 1000000)) > 0) {
            if ($this->sleep !== null) {
                ($this->sleep)($wait);
                break;
            }
            usleep(min(500, $wait) * 1000);
        }
    }
    private function links(): TokenFlowService
    {
        return $this->tokens ?? throw new \RuntimeException('Configure a TokenFlowService for identity mail');
    }
    private function issue(TokenPurpose $purpose, string $id, string $to, int $ttl, IdentityEvent $event): void
    {
        $created = $this->links()->create($purpose, $id, $ttl, (object) ['email' => $to], true);
        if ($this->delivery !== null) {
            try {
                ($this->delivery)(new DeliveryMessage($purpose, $to, $id, $created->token, $created->expiresAt, $this->baseUrl === null ? null : DeliveryUrl::forPurpose($this->baseUrl, $purpose, $created->token)));
            } catch (\Throwable) {
                try {
                    $invalidated = $this->links()->consume($purpose, $created->token) !== null;
                } catch (\Throwable) {
                    $invalidated = false;
                }
                $this->log($invalidated ? 'Delivery failed and the token was voided' : 'Delivery failed and token invalidation was not confirmed');
                $this->emit(new IdentityEvent(IdentityEventType::DeliveryFailed, hook: 'send' . $purpose->name, invalidated: $invalidated, error: 'Delivery failed'));
            }
        }
        $this->emit($event);
    }
    /** Send a reset link to the stored address with a uniform acknowledgement. */
    public function requestPasswordReset(string $email): void
    {
        $start = hrtime(true);
        $this->links();
        $email = Text::trim($email);
        $this->throttle($this->rateLimiters->passwordReset ?? $this->mailLimiter, 'pwreset:' . Text::emailKey($email), IdentityEventType::PasswordResetRateLimited, email: $email);
        $user = $this->users->findByEmail($email);
        try {
            $to = $user === null ? null : $this->users->emailOf($user);
            if ($user === null || $to === null || Text::trim($to) === '') {
                $this->emit(new IdentityEvent(IdentityEventType::PasswordResetRequested, email: $email));
            } else {
                $this->issue(TokenPurpose::PasswordReset, $user->id(), $to, $this->ttl->passwordResetMs, new IdentityEvent(IdentityEventType::PasswordResetRequested, $user->id(), email: $email));
            }
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable) {
            $this->log('Password reset credential unavailable');
            $this->emit(new IdentityEvent(IdentityEventType::CredentialMintFailed, flow: 'password_reset', error: 'Credential unavailable'));
        }
        $this->hold($start);
    }
    private function claim(TokenPurpose $purpose, #[\SensitiveParameter] Secret $token, IdentityEventType $failure, ?string $session = null): ResolvedToken|LinkRefusal
    {
        $links = $this->links();
        $result = $links->inspect($purpose, $token);
        if ($result instanceof ResolvedToken) {
            $email = $result->data->email ?? null;
            if ($email === null || is_string($email)) {
                if ($purpose === TokenPurpose::EmailVerification) {
                    if ($session === null || $session === '') {
                        return LinkRefusal::SignInRequired;
                    }
                    if ($session !== $result->subject) {
                        return LinkRefusal::WrongAccount;
                    }
                    $this->users->markEmailVerified($result->subject, $email);
                } elseif ($email !== null && $this->users->findByEmail($email)?->id() !== $result->subject) {
                    $result = TokenRefusal::Invalid;
                }
                if ($result instanceof ResolvedToken) {
                    $claimed = $links->consume($purpose, $token);
                    if ($claimed !== null && $claimed->subject === $result->subject && ($claimed->data->email ?? null) === $email) {
                        return $claimed;
                    }
                }
            }
        }
        $expired = $result === TokenRefusal::Expired;
        $reason = $purpose === TokenPurpose::PasswordReset ? LinkFailureReason::InvalidToken : ($expired ? LinkFailureReason::Expired : LinkFailureReason::Invalid);
        $this->emit(new IdentityEvent($failure, reason: $reason));
        return $expired ? LinkRefusal::Expired : LinkRefusal::Invalid;
    }
    /** Spend a reset link, replace the password and revoke existing sessions. */
    public function resetPassword(#[\SensitiveParameter] Secret $token, #[\SensitiveParameter] Secret $password): ?string
    {
        $links = $this->links();
        $this->passwordPolicy->assertValid($password);
        $binding = $this->claim(TokenPurpose::PasswordReset, $token, IdentityEventType::PasswordResetFailed);
        if ($binding instanceof LinkRefusal) {
            return null;
        }
        $id = $binding->subject;
        try {
            $revoked = $this->users->resetCredential($id, $this->passwords->hash($password));
        } catch (\Throwable $error) {
            $this->emit(new IdentityEvent(IdentityEventType::PasswordResetFailed, $id, reason: LinkFailureReason::CredentialWriteFailed));
            throw $error;
        }
        try {
            $links->invalidate(TokenPurpose::SignIn, $id);
        } catch (\Throwable) {
            $this->log('Sign-in link invalidation failed');
        }
        $email = $binding->data->email ?? null;
        if (is_string($email) && $email !== '') {
            try {
                $this->otpStore?->invalidate(Text::emailKey($email), TokenPurpose::SignIn->value);
            } catch (\Throwable) {
                $this->log('Sign-in code invalidation failed');
            }
        }
        try {
            $revoked += $this->sessions?->revokeAllByUser($id) ?? 0;
        } catch (\Throwable $error) {
            $this->emit(new IdentityEvent(IdentityEventType::PasswordResetFailed, $id, reason: LinkFailureReason::SessionRevocationFailed));
            throw $error;
        }
        try {
            $this->lockout?->reset($id);
        } catch (\Throwable $error) {
            $this->emit(new IdentityEvent(IdentityEventType::PasswordResetFailed, $id, reason: LinkFailureReason::LockoutResetFailed));
            throw $error;
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasswordResetCompleted, $id, sessionsRevoked: $revoked));
        return $id;
    }
    /** Supply the authenticated account ID and the mailbox read from its stored profile. */
    public function requestEmailVerification(string $userId, string $email): void
    {
        $this->links();
        $this->throttle($this->rateLimiters->emailVerification ?? $this->mailLimiter, 'verifyemail:' . $userId, IdentityEventType::EmailVerificationRateLimited, email: $email, userId: $userId);
        $this->issue(TokenPurpose::EmailVerification, $userId, $email, $this->ttl->emailVerificationMs, new IdentityEvent(IdentityEventType::EmailVerificationRequested, $userId, email: $email));
    }
    /** Supply the user ID from the authenticated session, or null for a signed-out visitor. */
    public function verifyEmail(#[\SensitiveParameter] Secret $token, ?string $sessionUserId): EmailVerified|LinkRefusal
    {
        $result = $this->claim(TokenPurpose::EmailVerification, $token, IdentityEventType::EmailVerificationFailed, $sessionUserId);
        if ($result instanceof LinkRefusal) {
            return $result;
        }
        $email = $result->data->email ?? null;
        if ($email !== null && !is_string($email)) {
            return LinkRefusal::Invalid;
        }
        $this->emit(new IdentityEvent(IdentityEventType::EmailVerificationCompleted, $result->subject, email: $email));
        return new EmailVerified($result->subject, $email);
    }
    /** Use the mailbox read from the locked account's stored profile for the unlock link. */
    public function requestAccountUnlock(string $userId, string $email): void
    {
        $this->links();
        $this->throttle($this->rateLimiters->accountUnlock ?? $this->mailLimiter, 'unlock:' . $userId, IdentityEventType::AccountUnlockRateLimited, email: $email, userId: $userId);
        $this->issue(TokenPurpose::AccountUnlock, $userId, $email, $this->ttl->accountUnlockMs, new IdentityEvent(IdentityEventType::AccountUnlockRequested, $userId, email: $email));
    }
    /** Redeem an unlock link before clearing the account lockout. */
    public function unlockAccount(#[\SensitiveParameter] Secret $token): AccountUnlocked|UnlockRefusal
    {
        $result = $this->claim(TokenPurpose::AccountUnlock, $token, IdentityEventType::AccountUnlockFailed);
        if ($result instanceof LinkRefusal) {
            return $result === LinkRefusal::Expired ? UnlockRefusal::Expired : UnlockRefusal::Invalid;
        }
        $this->lockout?->reset($result->subject);
        $this->emit(new IdentityEvent(IdentityEventType::AccountUnlockCompleted, $result->subject));
        return new AccountUnlocked($result->subject);
    }
}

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
     * @param null|\Closure(CodeDeliveryMessage):void $codeDelivery
     * @param list<LegacyPasswordVerifierInterface> $legacyVerifiers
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
        private ?RateLimiterInterface $mailLimiter = null,
        private IdentityTtl $ttl = new IdentityTtl(),
        private ?RevocableSessionServiceInterface $sessions = null,
        private ?\Udibo\OAuth2\Store\OtpStoreInterface $otpStore = null,
        private IdentityRateLimiters $rateLimiters = new IdentityRateLimiters(),
        private ?string $baseUrl = null,
        private ?IdentityOtpOptions $otp = null,
        private ?\Closure $codeDelivery = null,
        private array $legacyVerifiers = [],
    ) {
        if ($mailLimiter === null && ($tokens !== null || $delivery !== null || $otp !== null || $codeDelivery !== null)) {
            throw new \InvalidArgumentException('Mail flows need a mailLimiter over a store all workers share');
        }
        if ($otp !== null && $otpStore !== null) {
            throw new \InvalidArgumentException('Use otp for code issuance or otpStore for reset-only cleanup');
        }
        if ($failedSignInFloorMs < 0 || $failedSignInFloorMs > intdiv(PHP_INT_MAX, 1000)) {
            throw new \InvalidArgumentException('Invalid sign-in floor');
        }
    }
    /**
     * Apply the password policy and register a new account.
     * @param array<array-key,mixed> $profile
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
     * Authenticate or return null after the failed sign-in floor. Lookup and protection errors propagate. Migration writes are best effort.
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
        $legacy = $credential === null && $this->legacyVerifiers !== [] ? $this->users->getLegacyCredential($id) : null;
        if ($credential === null && ($legacy === null || $legacy->expose() === '')) {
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
            if ($credential !== null) {
                $accepted = $this->passwords->verify($password, $credential) && $password->expose() !== '' && $this->upgrade($id, $password, $credential);
            } elseif ($legacy !== null) {
                $verifier = LegacyPassword::find($this->legacyVerifiers, $legacy);
                try {
                    $verified = $password->expose() !== '' && $verifier?->verify($password, $legacy) === true;
                } catch (PasswordNotCheckedException) {
                    $this->equalize($password);
                    $this->emit(new IdentityEvent(IdentityEventType::SignInFailed, $id, $identifier, SignInFailureReason::NotChecked));
                    if ($this->lockout !== null && $this->lockout->releaseAttempt($id) && $attempt?->justLocked === true) {
                        $status = $this->lockout->status($id);
                        $attempt = $status->locked ? new LockoutFailureResult($status->failures, true, $status->lockedUntil) : null;
                    }
                    return false;
                } catch (\Throwable) {
                    $this->log('Imported password verifier failed');
                    $verified = false;
                }
                if ($verified && $verifier !== null) {
                    $accepted = $this->migrate($id, $password, $legacy, $verifier->id());
                }
                if (!$accepted) {
                    $this->equalize($password);
                }
            }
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
    private function migrate(string $id, #[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored, string $verifierId): bool
    {
        try {
            $changed = $this->users->replaceCredential($id, null, $this->passwords->hash($password), $stored);
        } catch (\Throwable) {
            $this->log('Password migration write failed');
            return true;
        }
        if (!$changed) {
            $latest = $this->users->getCredential($id);
            return $latest !== null && $this->passwords->verify($password, $latest);
        }
        try {
            $this->users->clearLegacyCredential($id);
        } catch (\Throwable) {
            $this->log('Imported hash cleanup failed');
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasswordUpgraded, $id, verifierId: $verifierId));
        return true;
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
    private function issue(TokenPurpose $purpose, string $id, string $to, int $ttl, IdentityEvent $event, ?string $binding = null): void
    {
        $data = (object) ['email' => $to];
        if ($binding !== null) {
            $data->binding = $binding;
        }
        $created = $this->links()->create($purpose, $id, $ttl, $data, true);
        if ($this->delivery !== null) {
            try {
                ($this->delivery)(new DeliveryMessage($purpose, $to, $id, $created->token, $created->expiresAt, $this->baseUrl === null ? null : DeliveryUrl::forPurpose($this->baseUrl, $purpose, $created->token, $binding), $binding));
            } catch (\Throwable) {
                try {
                    $invalidated = $this->links()->consume($purpose, $created->token) !== null;
                } catch (\Throwable) {
                    $invalidated = false;
                }
                $this->log($invalidated ? 'Delivery failed and the token was voided' : 'Delivery failed and token invalidation was not confirmed');
                $this->emit(new IdentityEvent(IdentityEventType::DeliveryFailed, hook: $purpose === TokenPurpose::SignIn ? 'sendSignInLink' : 'send' . $purpose->name, invalidated: $invalidated, error: 'Delivery failed'));
            }
        }
        $this->emit($event);
    }
    /** Send a reset link to the stored address with a uniform acknowledgement. */
    public function requestPasswordReset(string $email): void
    {
        $this->links();
        $this->requestMail(
            $email,
            'password_reset',
            $this->mailLimiter($this->rateLimiters->passwordReset),
            'pwreset:' . Text::emailKey($email),
            IdentityEventType::PasswordResetRateLimited,
            IdentityEventType::PasswordResetRequested,
            function (string $to, string $id, IdentityEvent $requested): void {
                $this->issue(TokenPurpose::PasswordReset, $id, $to, $this->ttl->passwordResetMs, $requested);
            },
        );
    }
    /** @param \Closure(string,string,IdentityEvent):void $mint */
    private function requestMail(string $email, string $flow, RateLimiterInterface $limiter, string $key, IdentityEventType $limited, IdentityEventType $requested, \Closure $mint): void
    {
        $start = hrtime(true);
        $email = Text::trim($email);
        $this->throttle($limiter, $key, $limited, email: $email);
        $user = $this->users->findByEmail($email);
        try {
            $to = $user === null ? null : $this->users->emailOf($user);
            if ($user === null || $to === null || Text::trim($to) === '') {
                $this->emit(new IdentityEvent($requested, email: $email));
            } else {
                $mint($to, $user->id(), new IdentityEvent($requested, $user->id(), email: $email));
            }
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable) {
            $this->log('Mail credential unavailable');
            $this->emit(new IdentityEvent(IdentityEventType::CredentialMintFailed, flow: $flow, error: 'Credential unavailable'));
        }
        $this->hold($start);
    }
    private function claim(TokenPurpose $purpose, #[\SensitiveParameter] Secret $token, IdentityEventType $failure, ?string $session = null, #[\SensitiveParameter] ?Secret $nonce = null, bool $requireBinding = false): ResolvedToken|LinkRefusal|SignInLinkRefusal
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
                    if ($purpose === TokenPurpose::SignIn) {
                        $binding = $result->data->binding ?? null;
                        if (is_string($binding) ? !SignInLinkBinding::verify($nonce, $binding) : ($binding !== null || $requireBinding)) {
                            $this->emit(new IdentityEvent($failure, reason: LinkFailureReason::OtherBrowser));
                            return SignInLinkRefusal::OtherBrowser;
                        }
                    }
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
        if (!$binding instanceof ResolvedToken) {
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
                if ($this->otp !== null) {
                    $this->otp->codes->invalidate($email, TokenPurpose::SignIn->value);
                } else {
                    $this->otpStore?->invalidate(Text::emailKey($email), TokenPurpose::SignIn->value);
                }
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
        $this->throttle($this->mailLimiter($this->rateLimiters->emailVerification), 'verifyemail:' . $userId, IdentityEventType::EmailVerificationRateLimited, email: $email, userId: $userId);
        $this->issue(TokenPurpose::EmailVerification, $userId, $email, $this->ttl->emailVerificationMs, new IdentityEvent(IdentityEventType::EmailVerificationRequested, $userId, email: $email));
    }
    /** Supply the user ID from the authenticated session, or null for a signed-out visitor. */
    public function verifyEmail(#[\SensitiveParameter] Secret $token, ?string $sessionUserId): EmailVerified|LinkRefusal
    {
        $result = $this->claim(TokenPurpose::EmailVerification, $token, IdentityEventType::EmailVerificationFailed, $sessionUserId);
        if (!$result instanceof ResolvedToken) {
            return $result instanceof LinkRefusal ? $result : LinkRefusal::Invalid;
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
        $this->throttle($this->mailLimiter($this->rateLimiters->accountUnlock), 'unlock:' . $userId, IdentityEventType::AccountUnlockRateLimited, email: $email, userId: $userId);
        $this->issue(TokenPurpose::AccountUnlock, $userId, $email, $this->ttl->accountUnlockMs, new IdentityEvent(IdentityEventType::AccountUnlockRequested, $userId, email: $email));
    }
    /** Redeem an unlock link before clearing the account lockout. */
    public function unlockAccount(#[\SensitiveParameter] Secret $token): AccountUnlocked|UnlockRefusal
    {
        $result = $this->claim(TokenPurpose::AccountUnlock, $token, IdentityEventType::AccountUnlockFailed);
        if (!$result instanceof ResolvedToken) {
            return $result === LinkRefusal::Expired ? UnlockRefusal::Expired : UnlockRefusal::Invalid;
        }
        $this->lockout?->reset($result->subject);
        $this->emit(new IdentityEvent(IdentityEventType::AccountUnlockCompleted, $result->subject));
        return new AccountUnlocked($result->subject);
    }
    /** Send a link carrying the public browser binding. Keep the nonce in the browser. */
    public function requestSignInLink(string $email, ?string $binding = null, ?int $ttlMs = null): void
    {
        $this->links();
        $ttl = $ttlMs ?? $this->ttl->signInLinkMs;
        if ($ttl < 1) {
            throw new \InvalidArgumentException('Invalid sign-in link lifetime');
        }
        $this->requestMail(
            $email,
            'signin_link',
            $this->mailLimiter($this->rateLimiters->signInLink),
            'pwless:' . Text::emailKey($email),
            IdentityEventType::SignInLinkRateLimited,
            IdentityEventType::SignInLinkRequested,
            function (string $to, string $id, IdentityEvent $requested) use ($ttl, $binding): void {
                $this->issue(TokenPurpose::SignIn, $id, $to, $ttl, $requested, $binding);
            },
        );
    }
    /** Check mailbox ownership and browser proof before claiming a sign-in link. */
    public function consumeSignInLink(#[\SensitiveParameter] Secret $token, #[\SensitiveParameter] ?Secret $nonce = null, bool $requireBinding = false): SignInLinkConsumed|SignInLinkRefusal
    {
        $result = $this->claim(TokenPurpose::SignIn, $token, IdentityEventType::SignInLinkFailed, nonce: $nonce, requireBinding: $requireBinding);
        if ($result instanceof SignInLinkRefusal) {
            return $result;
        }
        if ($result instanceof LinkRefusal) {
            return $result === LinkRefusal::Expired ? SignInLinkRefusal::Expired : SignInLinkRefusal::Invalid;
        }
        $this->emit(new IdentityEvent(IdentityEventType::SignInLinkConsumed, $result->subject));
        $email = $result->data->email ?? null;
        return new SignInLinkConsumed($result->subject, is_string($email) ? $email : null);
    }
    private function codes(): EmailOtpService
    {
        return $this->otp->codes ?? throw new \RuntimeException('Configure IdentityOtpOptions for sign-in codes');
    }
    /** Request a code without revealing whether the mailbox is registered. */
    public function requestSignInCode(string $email): void
    {
        $otp = $this->codes();
        $purpose = TokenPurpose::SignIn->value;
        $this->requestMail(
            $email,
            'signin_code',
            $this->mailLimiter($this->rateLimiters->signInCode),
            EmailOtpService::rateKey($purpose, $email),
            IdentityEventType::SignInCodeRateLimited,
            IdentityEventType::SignInCodeRequested,
            function (string $to, string $id, IdentityEvent $requested) use ($otp, $purpose): void {
                $otp->request($to, $purpose, function (#[\SensitiveParameter] Secret $code, \DateTimeImmutable $expires, string $deliveryId) use ($otp, $to, $id): void {
                    if ($this->codeDelivery === null) {
                        return;
                    }
                    try {
                        ($this->codeDelivery)(new CodeDeliveryMessage($to, $id, $code, $expires));
                    } catch (\Throwable) {
                        $invalidated = true;
                        try {
                            $otp->invalidateCode($deliveryId);
                        } catch (\Throwable) {
                            $invalidated = false;
                        }
                        $this->log($invalidated ? 'Code delivery failed' : 'Code delivery and cleanup failed');
                        $this->emit(new IdentityEvent(IdentityEventType::DeliveryFailed, hook: 'sendSignInCode', invalidated: $invalidated, error: 'Delivery failed'));
                    }
                }, $id);
                $this->emit($requested);
            },
        );
    }
    /** Return the verified account ID only to the successful claimant; hold every refusal to the failed-sign-in floor. */
    public function verifySignInCode(string $email, #[\SensitiveParameter] Secret $code): ?SignInCodeVerified
    {
        $otp = $this->codes();
        $purpose = TokenPurpose::SignIn->value;
        $email = Text::trim($email);
        $key = EmailOtpService::rateKey($purpose, $email);
        $limiter = $this->mailLimiter($this->rateLimiters->signInCode);
        $this->throttle($limiter, $key, IdentityEventType::SignInCodeRateLimited, email: $email);
        $start = hrtime(true);
        $user = $this->users->findByEmail($email);
        try {
            $stored = $user === null ? null : $this->users->emailOf($user);
        } catch (\Throwable) {
            $this->log('Email lookup failed');
            $stored = null;
        }
        if ($stored !== null && Text::trim($stored) === '') {
            $stored = null;
        }
        $result = $otp->verify($stored ?? $email, $purpose, $code, $user?->id());
        if ($user === null || $stored === null || $result !== VerifyOtpResult::Success) {
            $reason = $user === null || $stored === null ? SignInCodeFailureReason::UnknownEmail : match ($result) {
                VerifyOtpResult::Expired => SignInCodeFailureReason::Expired,
                VerifyOtpResult::Locked => SignInCodeFailureReason::Locked,
                default => SignInCodeFailureReason::Invalid,
            };
            $this->emit(new IdentityEvent(IdentityEventType::SignInCodeFailed, reason: $reason, email: $email));
            $this->hold($start);
            return null;
        }
        try {
            $limiter->reset($key);
        } catch (\Throwable) {
            $this->log('Code budget reset failed');
        }
        $this->emit(new IdentityEvent(IdentityEventType::SignInCodeVerified, $user->id()));
        return new SignInCodeVerified($user->id());
    }
    private function mailLimiter(?RateLimiterInterface $override): RateLimiterInterface
    {
        return $override ?? $this->mailLimiter ?? throw new \LogicException('Mail flows need a mailLimiter');
    }
}

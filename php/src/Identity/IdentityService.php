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
    private function throttle(string $identifier): void
    {
        if ($this->signInLimiter === null) {
            return;
        }
        try {
            $decision = $this->signInLimiter->check($this->key($identifier));
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable $error) {
            if ($this->protectionMode === ProtectionMode::Enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: 1000, previous: $error);
            }
            $this->log('Sign-in limiter unavailable');
            return;
        }
        if (!$decision->allowed) {
            $delay = max(1, $decision->retryAfterMs);
            $this->emit(new IdentityEvent(IdentityEventType::SignInRateLimited, identifier: $identifier, enforced: $this->protectionMode === ProtectionMode::Enforce, retryAfterMs: $delay));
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
        $this->throttle($identifier);
        $user = $identifier === '' ? null : $this->users->findByIdentifier($identifier);
        $accepted = $user === null ? $this->resolve($identifier, $password) : ($this->check($user->id(), $identifier, $password) ? $user : null);
        if ($accepted === null) {
            while (($wait = $this->failedSignInFloorMs - intdiv(hrtime(true) - $start, 1000000)) > 0) {
                if ($this->sleep !== null) {
                    ($this->sleep)($wait);
                    break;
                }
                usleep(min(500, $wait) * 1000);
            }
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
}

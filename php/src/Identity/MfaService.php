<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Crypto\{Totp,RecoveryCode};
use Udibo\OAuth2\Store\MfaStoreInterface;

/**
 * Enroll and check second factors for an authenticated account.
 * @example examples/mfa.php
 */
final readonly class MfaService
{
    /**
     * Use shared storage and a rate limiter whose store all workers share, such as
     * `new DefaultRateLimiter(new PdoWindowStore(...))`. A `MemoryRateLimitStore` only
     * counts within one long-lived worker; under PHP-FPM it starts empty on every request.
     * @param null|\Closure(IdentityEvent):void $onEvent
     */
    public function __construct(
        private MfaStoreInterface $store,
        private ClockInterface $clock,
        private RateLimiterInterface $rateLimiter,
        private MfaTotpOptions $totp = new MfaTotpOptions(),
        private int $recoveryCodeCount = 10,
        private ProtectionMode $protectionMode = ProtectionMode::Enforce,
        private ?\Closure $onEvent = null,
        private ?LoggerInterface $logger = null,
        private \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if ($recoveryCodeCount < 1) {
            throw new \InvalidArgumentException('Expected a positive recovery code count');
        }
    }
    /** Report whether the account has a confirmed factor. */
    public function isEnrolled(string $userId): bool
    {
        return $this->enrollmentStatus($userId) === MfaEnrollmentStatus::Active;
    }
    /** Distinguish pending setup from an active factor. */
    public function enrollmentStatus(string $userId): MfaEnrollmentStatus
    {
        $record = $this->store->getTotp($userId);
        if ($record?->secretBase32 !== null) {
            return MfaEnrollmentStatus::Active;
        }
        return $record?->pendingSecretBase32 !== null ? MfaEnrollmentStatus::Pending : MfaEnrollmentStatus::None;
    }
    /** Begin enrollment after reauthentication. A second start replaces a pending key. */
    public function startEnrollment(string $userId, string $issuer, string $accountName): MfaEnrollmentStart
    {
        if (($this->store->getTotp($userId)?->secretBase32?->expose() ?? '') !== '') {
            throw new IdentityError(IdentityErrorCode::MfaAlreadyEnrolled);
        }
        $key = Totp::generate($this->engine)->base32;
        $uri = Totp::provisioningUri($key, $issuer, $accountName, $this->totp->digits, $this->totp->periodSeconds, $this->totp->algorithm);
        $this->store->setPendingTotp($userId, $key);
        return new MfaEnrollmentStart($key, $uri);
    }
    private function step(#[\SensitiveParameter] Secret $key, #[\SensitiveParameter] Secret $code): ?int
    {
        return Totp::verify(Totp::decode($key->expose()), $code, $this->clock, digits: $this->totp->digits, periodSeconds: $this->totp->periodSeconds, algorithm: $this->totp->algorithm, windows: $this->totp->windows);
    }
    /** Confirm the current pending seed and spend its confirmation step. */
    public function confirmEnrollment(string $userId, #[\SensitiveParameter] Secret $code): ?MfaEnrollmentConfirmation
    {
        $this->throttle($userId);
        $record = $this->store->getTotp($userId);
        if (($record?->secretBase32?->expose() ?? '') !== '') {
            throw new IdentityError(IdentityErrorCode::MfaAlreadyEnrolled);
        }
        $pending = $record?->pendingSecretBase32;
        if ($pending === null || $pending->expose() === '') {
            return null;
        }
        $step = $this->step($pending, $code);
        if ($step === null || !$this->store->activateTotp($userId, $pending, $step)) {
            return null;
        }
        try {
            $codes = $this->issue($userId);
        } catch (\Throwable $error) {
            $this->store->clearTotp($userId);
            throw $error;
        }
        $this->reset($userId);
        $this->emit(new IdentityEvent(IdentityEventType::MfaEnrollmentConfirmed, $userId));
        return new MfaEnrollmentConfirmation($codes);
    }
    /** Verify the selected factor or try both. Only MfaVerified authorizes the next step. */
    public function verify(string $userId, #[\SensitiveParameter] Secret $code, ?MfaMethod $method = null): MfaVerified|MfaVerifyFailureReason
    {
        $this->throttle($userId);
        $key = $this->store->getTotp($userId)?->secretBase32;
        if ($key !== null && $key->expose() !== '') {
            if ($method !== MfaMethod::Recovery) {
                $step = $this->step($key, $code);
                if ($step !== null) {
                    if (!$this->store->advanceLastStep($userId, $step)) {
                        return $this->failed($userId, MfaVerifyFailureReason::Replayed);
                    }
                    return $this->success($userId, MfaMethod::Totp);
                }
            }
            if ($method !== MfaMethod::Totp && strlen(RecoveryCode::normalize($code)->expose()) === RecoveryCode::LENGTH) {
                $hash = RecoveryCode::hash($code);
                $hashes = $this->store->getRecoveryHashes($userId);
                if ($this->store->consumeRecoveryHash($userId, $hash)) {
                    $left = 0;
                    foreach ($hashes as $stored) {
                        if (!hash_equals($stored, $hash)) {
                            ++$left;
                        }
                    }
                    return $this->success($userId, MfaMethod::Recovery, $left);
                }
            }
        }
        return $this->failed($userId, MfaVerifyFailureReason::Invalid);
    }
    /** Disable both factors after reauthentication. */
    public function disable(string $userId): void
    {
        $this->store->setRecoveryHashes($userId, []);
        $this->store->clearTotp($userId);
        $this->emit(new IdentityEvent(IdentityEventType::MfaDisabled, $userId));
    }
    /** @return list<Secret> Replace all recovery codes after reauthentication. */
    public function regenerateRecoveryCodes(string $userId): array
    {
        if (!$this->isEnrolled($userId)) {
            throw new IdentityError(IdentityErrorCode::MfaNotEnrolled);
        }
        $codes = $this->issue($userId);
        $this->emit(new IdentityEvent(IdentityEventType::MfaRecoveryCodesRegenerated, $userId));
        return $codes;
    }
    /** @return list<Secret> */
    private function issue(string $userId): array
    {
        $codes = [];
        $hashes = [];
        for ($i = 0;$i < $this->recoveryCodeCount;$i++) {
            $code = RecoveryCode::generate($this->engine);
            $codes[] = $code;
            $hashes[] = RecoveryCode::hash($code);
        }
        $this->store->setRecoveryHashes($userId, $hashes);
        return $codes;
    }
    private function reset(string $userId): void
    {
        try {
            $this->rateLimiter->reset('mfa:verify:' . $userId);
        } catch (\Throwable) {
            $this->log('MFA throttle reset failed');
        }
    }
    private function success(string $userId, MfaMethod $method, ?int $remaining = null): MfaVerified
    {
        $this->reset($userId);
        $this->emit(new IdentityEvent(IdentityEventType::MfaVerifySucceeded, $userId, method: $method, remainingRecoveryCodes: $remaining));
        return new MfaVerified($method, $remaining);
    }
    private function failed(string $userId, MfaVerifyFailureReason $reason): MfaVerifyFailureReason
    {
        $this->emit(new IdentityEvent(IdentityEventType::MfaVerifyFailed, $userId, reason: $reason));
        return $reason;
    }
    private function throttle(string $userId): void
    {
        $enforce = $this->protectionMode === ProtectionMode::Enforce;
        try {
            $decision = $this->rateLimiter->check('mfa:verify:' . $userId);
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable $error) {
            if ($enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: 1000, previous: $error);
            }
            $this->log('MFA limiter unavailable');
            return;
        }
        if (!$decision->allowed) {
            $delay = max(1, $decision->retryAfterMs);
            $this->emit(new IdentityEvent(IdentityEventType::MfaVerifyRateLimited, $userId, enforced: $enforce, retryAfterMs: $delay));
            if ($enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: $delay);
            }
        }
    }
    private function emit(IdentityEvent $event): void
    {
        if ($this->onEvent !== null) {
            try {
                ($this->onEvent)($event);
            } catch (\Throwable) {
                $this->log('MFA event callback failed');
            }
        }
    }
    private function log(string $message): void
    {
        try {
            $this->logger?->error($message);
        } catch (\Throwable) {
            // A failed diagnostic cannot change the verification result.
        }
    }
}

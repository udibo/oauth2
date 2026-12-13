<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Store\OtpStoreInterface;

/** Email code settings for IdentityService, which owns the shared throttle. */
final readonly class IdentityOtpOptions
{
    /** @internal One service per identity configuration, without a second limiter. */
    public EmailOtpService $codes;
    /** Supply the same store for every worker handling codes and password resets. */
    public function __construct(OtpStoreInterface $store, ClockInterface $clock, ?int $digits = null, ?int $ttlMs = null, ?int $maxAttempts = null, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $settings = [];
        if ($digits !== null) {
            $settings['digits'] = $digits;
        }
        if ($ttlMs !== null) {
            $settings['ttlMs'] = $ttlMs;
        }
        if ($maxAttempts !== null) {
            $settings['maxAttempts'] = $maxAttempts;
        }
        $this->codes = new EmailOtpService($store, $clock, ...$settings, engine: $engine);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Log\LoggerInterface;
use Udibo\OAuth2\Secret;

/** Challenge result including whether the outage policy was needed. */
final readonly class CaptchaOutcome
{
    /** Keep a declined proof separate from an unavailable service. */
    private function __construct(
        /** Whether the challenge allows continuing. */
        public CaptchaDecision $decision,
        /** Whether a proof was required. */
        public bool $challenged,
        /** Optional risk score. */
        public ?float $score = null,
        /** True when provider failure triggered the configured policy. */
        public bool $degraded = false,
    ) {}
    /** A missing proof always fails when a provider is configured. Set failOpen to false to refuse outages too. */
    public static function verify(?CaptchaProviderInterface $provider, #[\SensitiveParameter] ?Secret $token, ?CaptchaVerifyContext $context = null, bool $failOpen = true, ?LoggerInterface $logger = null): self
    {
        if ($provider === null) {
            return new self(CaptchaDecision::Pass, false);
        }
        if ($token === null || $token->expose() === '') {
            return new self(CaptchaDecision::Fail, true);
        }
        try {
            $result = $provider->verify($token, $context);
        } catch (\Throwable) {
            try {
                $logger?->error('CAPTCHA provider unavailable', ['fail_open' => $failOpen]);
            } catch (\Throwable) {
                // The configured policy also applies when diagnostics fail.
            }
            return new self($failOpen ? CaptchaDecision::Pass : CaptchaDecision::Fail, true, degraded: true);
        }
        return new self($result->success ? CaptchaDecision::Pass : CaptchaDecision::Fail, true, $result->score);
    }
}

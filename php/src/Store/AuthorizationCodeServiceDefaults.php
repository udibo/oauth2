<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Secret,SystemClock};

/** Reusable opaque code generation and expiry for application-owned authorization code services. */
final readonly class AuthorizationCodeServiceDefaults
{
    private \Random\Randomizer $random;
    private \DateInterval $duration;

    /** Use a ten-minute lifetime unless the application supplies its own. */
    public function __construct(
        private ClockInterface $clock = new SystemClock(),
        int $lifetimeSeconds = 600,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if ($lifetimeSeconds <= 0) {
            throw new \InvalidArgumentException('Code lifetime must be positive');
        }
        try {
            $this->duration = new \DateInterval("PT{$lifetimeSeconds}S");
        } catch (\DateMalformedIntervalStringException $e) {
            throw new \InvalidArgumentException('Unsupported code lifetime', previous: $e);
        }
        $this->random = new \Random\Randomizer($engine);
    }

    /** Issue an opaque UUIDv4 credential. */
    public function generateCode(): Secret
    {
        return OpaqueCredential::generate($this->random);
    }

    /** Add the configured lifetime in seconds to the service clock. */
    public function expiresAt(): \DateTimeImmutable
    {
        return $this->clock->now()->add($this->duration);
    }
}

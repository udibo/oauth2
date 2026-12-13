<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Registered WebAuthn public credential and its last observed authenticator state. */
final readonly class Passkey
{
    /** @var list<string> Transport hints reported by the browser. */
    public array $transports;

    /** @param list<string> $transports Browser transport hints. */
    public function __construct(
        /** Globally unique base64url credential identifier. */
        public string $credentialId,
        /** Account that owns this credential. */
        public string $userId,
        /** Relying party for which registration succeeded. */
        public string $rpId,
        /** Binary COSE public key. */
        public string $publicKey,
        /** Last observed unsigned signature counter. */
        public int $signCount,
        array $transports,
        /** Unattested model hint for display only. */
        public string $aaguid,
        /** Whether this credential is eligible for backup. */
        public bool $multiDevice,
        /** Backup flag on the latest observation. */
        public bool $backedUp,
        /** Owner-chosen display label. */
        public string $name,
        /** Registration instant. */
        public \DateTimeImmutable $createdAt,
        /** Most recent successful assertion, if any. */
        public ?\DateTimeImmutable $lastUsedAt = null,
    ) {
        if ($credentialId === '' || $userId === '' || $rpId === '' || $publicKey === '' || $signCount < 0 || $signCount > 0xffffffff) {
            throw new \InvalidArgumentException('Invalid passkey binding or signature count');
        }
        $this->transports = self::snapshot($transports);
    }

    /**
     * @param array<array-key, mixed> $transports
     * @return list<string>
     */
    private static function snapshot(array $transports): array
    {
        $copy = [];
        foreach ($transports as $transport) {
            $copy[] = is_string($transport) ? $transport : throw new \InvalidArgumentException('Invalid passkey transport');
        }
        return $copy;
    }
}

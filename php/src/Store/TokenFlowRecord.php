<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Immutable single-use link record. Keep the presented link token out of storage. */
final readonly class TokenFlowRecord
{
    private ?Secret $payload;

    /** Snapshot the complete binding object including application-defined fields. */
    public function __construct(
        /** SHA-256 digest of the link token. */
        public string $tokenHash,
        /** Operation authorized by this link. */
        public string $purpose,
        /** Account or mailbox to which the action applies. */
        public string $subject,
        /** Exclusive expiry instant. */
        public \DateTimeImmutable $expiresAt,
        /** Issuance instant. */
        public \DateTimeImmutable $createdAt,
        #[\SensitiveParameter]
        ?\stdClass $data = null,
        /** First successful claim, absent on pending links. */
        public ?\DateTimeImmutable $consumedAt = null,
    ) {
        if ($tokenHash === '') {
            throw new \InvalidArgumentException('Missing token digest');
        }
        $this->payload = $data === null ? null : new Secret(json_encode($data, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION, 510));
        $this->data();
    }

    /** Return a detached copy of the application's link metadata. */
    public function data(): ?\stdClass
    {
        if ($this->payload === null) {
            return null;
        }
        $value = json_decode($this->payload->expose(), flags: JSON_THROW_ON_ERROR);
        return $value instanceof \stdClass ? $value : throw new \InvalidArgumentException('Expected object link data');
    }
}

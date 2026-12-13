<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Immutable snapshot of a public discovery document and its freshness deadline. */
final readonly class DiscoveryCacheEntry
{
    private string $json;

    /** Snapshot metadata in object mode so numeric object keys and empty objects round trip. */
    public function __construct(
        \stdClass $metadata,
        /** Exclusive expiry instant, or null for an unbounded lifetime. */
        public ?\DateTimeImmutable $expiresAt,
    ) {
        $this->json = json_encode($metadata, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION, 511);
    }

    /** Return a detached object so changes cannot affect later lookups. */
    public function metadata(): \stdClass
    {
        $document = json_decode($this->json, flags: JSON_THROW_ON_ERROR);
        return $document instanceof \stdClass ? $document : throw new \UnexpectedValueException('Invalid metadata');
    }
}

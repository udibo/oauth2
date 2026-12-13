<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Public session display fields. Never include cookie values, hashes or tokens. */
final readonly class SessionSummary
{
    /** Pass UTF-8 text. Omit undecodable display hints and render browser text to users as untrusted input. */
    public function __construct(
        /** Stable non-secret record ID distinct from any authentication credential. */
        public string $id,
        /** Session creation time. */
        public \DateTimeImmutable $createdAt,
        /** Most recent recorded activity. */
        public \DateTimeImmutable $lastSeenAt,
        /** Optional browser User-Agent header. */
        public ?string $userAgent = null,
        /** Optional city, region or country. Never use the raw address. */
        public ?string $location = null,
    ) {
        if (!mb_check_encoding([$id, $userAgent ?? '', $location ?? ''], 'UTF-8')) {
            throw new \InvalidArgumentException('Expected UTF-8 session fields');
        }
        if ($id === '') {
            throw new \InvalidArgumentException('A session needs a display ID');
        }
    }
}

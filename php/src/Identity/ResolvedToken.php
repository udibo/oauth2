<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Subject and metadata from a validated link. */
final readonly class ResolvedToken
{
    /** Include a detached copy of the stored metadata. */
    public function __construct(
        /** Bound account or mailbox. */
        public string $subject,
        /** Optional application fields. */
        #[\SensitiveParameter]
        public ?\stdClass $data,
    ) {}
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\ClientInterface;

/**
 * A previously exchanged code was presented again and its tokens were revoked.
 * @template-covariant TClient of ClientInterface
 */
final readonly class CodeReuseEvent
{
    /**
     * The client identifies the registration, not necessarily the actor behind a replay.
     * @param TClient $client
     */
    public function __construct(
        /** Lowercase hex SHA-256 digest for incident correlation. */
        public string $codeHash,
        /** Client whose tokens were revoked. */
        public ClientInterface $client,
    ) {}
}

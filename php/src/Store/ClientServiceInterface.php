<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, UserInterface};

/**
 * Resolve an application client, its credentials and its optional owner.
 * @template TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
interface ClientServiceInterface
{
    /** @return TClient|null Registered client without authentication. */
    public function get(string $id): ?ClientInterface;

    /** @return TClient|null Confidential client with matching credentials or public client without credentials. */
    public function getAuthenticated(string $id, #[\SensitiveParameter] ?string $secret = null): ?ClientInterface;

    /**
     * Return a machine identity for client credentials, if configured. Never impersonate the human owner.
     * @param TClient $client
     * @return TUser|null
     */
    public function getUser(ClientInterface $client): ?UserInterface;
}

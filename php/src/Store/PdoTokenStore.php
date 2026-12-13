<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ClientInterface, UserInterface};

/**
 * Durable token store for a dedicated connection. Install schema/tokens.sql.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends ReferenceTokenStore<TClient,TUser>
 */
final readonly class PdoTokenStore extends ReferenceTokenStore
{
    /**
     * Resolve client and user IDs through the supplied application services.
     * @param ClientServiceInterface<TClient,TUser> $clients
     * @param UserServiceInterface<TUser> $users
     */
    public function __construct(\PDO $connection, ClientServiceInterface $clients, UserServiceInterface $users, ClockInterface $clock)
    {
        parent::__construct(new PdoTokenRows($connection), $clients, $users, $clock);
    }
}

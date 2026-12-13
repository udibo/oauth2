<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ClientInterface, UserInterface};

/**
 * Single-worker reference token store.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends ReferenceTokenStore<TClient,TUser>
 */
final readonly class MemoryTokenStore extends ReferenceTokenStore
{
    /**
     * Resolve client and user IDs through the supplied application services.
     * @param ClientServiceInterface<TClient,TUser> $clients
     * @param UserServiceInterface<TUser> $users
     */
    public function __construct(ClientServiceInterface $clients, UserServiceInterface $users, ClockInterface $clock)
    {
        parent::__construct(new MemoryTokenRows(), $clients, $users, $clock);
    }
}

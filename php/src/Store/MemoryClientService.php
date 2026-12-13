<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, Secret, UserInterface};

/**
 * Per-worker client registrations. Only digests of issued secrets are retained.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements ClientServiceInterface<TClient,TUser>
 */
final class MemoryClientService implements ClientServiceInterface
{
    /** @var array<string,TClient> */
    private array $clients = [];
    /** @var array<string,string|null> */
    private array $digests = [];
    /** @var array<string,string|null> */
    private array $owners = [];

    /** @param UserServiceInterface<TUser> $users Directory for resolving registrations with an owner. */
    public function __construct(private readonly UserServiceInterface $users) {}

    /**
     * Supply a high-entropy secret for confidential clients only.
     * @param TClient $client
     */
    public function add(ClientInterface $client, #[\SensitiveParameter] ?Secret $secret = null, ?string $ownerUserId = null): void
    {
        $id = $client->registration()->id;
        if (isset($this->clients[$id]) || $ownerUserId === '' || $this->users->get($id) !== null) {
            throw new \InvalidArgumentException('Invalid or duplicate client');
        }
        $digest = ClientCredential::digest($secret);
        if ($this->users instanceof MemoryUserService) {
            $this->users->reserveClientId($id);
        }
        $this->digests[$id] = $digest;
        $this->clients[$id] = $client;
        $this->owners[$id] = $ownerUserId;
    }

    /** Return a registration without authenticating it. */
    public function get(string $id): ?ClientInterface
    {
        return $this->clients[$id] ?? null;
    }

    /** Verify a confidential secret or require its absence on a public client. */
    public function getAuthenticated(string $id, #[\SensitiveParameter] ?string $secret = null): ?ClientInterface
    {
        if ($secret === Secret::PLACEHOLDER || !isset($this->clients[$id])) {
            return null;
        }
        return ClientCredential::accepts($this->digests[$id], $secret) ? $this->clients[$id] : null;
    }

    /** Resolve the current owner without caching a mutable user object. */
    public function getUser(ClientInterface $client): ?UserInterface
    {
        $owner = $this->owners[$client->registration()->id] ?? null;
        return $owner === null ? null : $this->users->get($owner);
    }
}

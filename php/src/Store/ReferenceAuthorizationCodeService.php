<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthorizationCode, ClientInterface, Scope, Secret, UserInterface};

/**
 * Code service obtained from the issuing token store.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements AuthorizationCodeServiceInterface<TClient,TUser>
 */
final readonly class ReferenceAuthorizationCodeService implements AuthorizationCodeServiceInterface
{
    private \Random\Randomizer $random;
    private \DateInterval $duration;

    /**
     * @internal
     * @param ClientServiceInterface<TClient,TUser> $clients
     * @param UserServiceInterface<TUser> $users
     */
    public function __construct(
        private TokenRowsInterface $rows,
        private ClientServiceInterface $clients,
        private UserServiceInterface $users,
        private ClockInterface $clock,
        int $lifetimeSeconds,
        \Random\CryptoSafeEngine $engine,
    ) {
        if ($lifetimeSeconds <= 0) {
            throw new \InvalidArgumentException('Code lifetime must be positive');
        }
        try {
            $this->duration = new \DateInterval("PT{$lifetimeSeconds}S");
        } catch (\DateMalformedIntervalStringException $e) {
            throw new \InvalidArgumentException('Unsupported code lifetime', previous: $e);
        }
        $this->random = new \Random\Randomizer($engine);
    }

    /** Issue an opaque UUIDv4 credential. */
    public function generateCode(ClientInterface $client, UserInterface $user, ?Scope $scope = null): Secret
    {
        return OpaqueCredential::generate($this->random);
    }

    /** Add the configured lifetime in seconds to the service clock. */
    public function expiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): \DateTimeImmutable
    {
        return $this->clock->now()->add($this->duration);
    }

    /** Save only a digest of the code. */
    public function save(#[\SensitiveParameter] AuthorizationCode $authorizationCode): AuthorizationCode
    {
        $record = StoredAuthorizationCode::snapshot($authorizationCode);
        $this->rows->atomic(fn() => $this->rows->saveCode($record));
        return $authorizationCode;
    }

    /** Look up current principals and restore the exact saved authorization. */
    public function get(#[\SensitiveParameter] string $code): ?AuthorizationCode
    {
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            return null;
        }
        $hash = hash('sha256', $code);
        $wire = $this->rows->code($hash);
        if ($wire === null) {
            return null;
        }
        $data = json_decode($wire, depth: 32, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || ($data->hash ?? null) !== $hash) {
            throw new \UnexpectedValueException('Invalid authorization code row');
        }
        $clientId = StoredToken::required($data, 'client');
        $userId = StoredToken::required($data, 'user');
        $client = $this->clients->get($clientId);
        $user = $this->users->get($userId);
        if ($client?->registration()->id !== $clientId || $user?->id() !== $userId) {
            return null;
        }
        $scope = StoredToken::text($data, 'scope');
        $record = new AuthorizationCode(
            new Secret($code),
            StoredToken::time(StoredToken::required($data, 'expiry')) ?? throw new \UnexpectedValueException('Missing code expiry'),
            $client,
            $user,
            $scope === null ? null : new Scope($scope),
            StoredToken::text($data, 'redirectUri'),
            StoredToken::text($data, 'challenge'),
            StoredToken::text($data, 'challengeMethod'),
            StoredToken::text($data, 'nonce'),
            StoredToken::context($data->context ?? null),
            StoredToken::text($data, 'resource'),
            StoredToken::actor($data->actor ?? null),
        );
        if (StoredAuthorizationCode::snapshot($record)->payload !== $wire) {
            throw new \UnexpectedValueException('Incomplete authorization record');
        }
        return $record;
    }

    /** Atomically remove a code by its digest. */
    public function revoke(#[\SensitiveParameter] string $code): bool
    {
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            return false;
        }
        $hash = hash('sha256', $code);
        return $this->rows->atomic(fn(): bool => $this->rows->claimCode($hash));
    }
}

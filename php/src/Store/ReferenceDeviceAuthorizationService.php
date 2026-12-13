<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, DeviceAuthorizationKey, Expiry, Scope, Secret, UserInterface};

/**
 * Device authorizations paired with a transactional token store.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements DeviceAuthorizationServiceInterface<TClient,TUser>
 */
final readonly class ReferenceDeviceAuthorizationService implements DeviceAuthorizationServiceInterface
{
    private const string ALPHABET = 'BCDFGHJKLMNPQRSTVWXYZ23456789';
    private \DateInterval $duration;
    private \Random\Randomizer $random;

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
        private int $lifetimeSeconds,
        private int $intervalSeconds,
        \Random\CryptoSafeEngine $engine,
    ) {
        if ($lifetimeSeconds <= 0 || $intervalSeconds < 0) {
            throw new \InvalidArgumentException('Invalid device authorization timing');
        }
        try {
            $this->duration = new \DateInterval("PT{$lifetimeSeconds}S");
        } catch (\DateMalformedIntervalStringException $e) {
            throw new \InvalidArgumentException('Unsupported lifetime', previous: $e);
        }
        $this->random = new \Random\Randomizer($engine);
    }

    /** Lifetime in seconds. */
    public function lifetimeSeconds(): int
    {
        return $this->lifetimeSeconds;
    }

    /** Initial poll interval in seconds. */
    public function intervalSeconds(): int
    {
        return $this->intervalSeconds;
    }

    /** Generate an opaque UUIDv4. */
    public function generateDeviceCode(ClientInterface $client, ?Scope $scope = null): Secret
    {
        return OpaqueCredential::generate($this->random);
    }

    /** Generate two groups of four uniformly sampled characters. */
    public function generateUserCode(ClientInterface $client, ?Scope $scope = null): Secret
    {
        $code = '';
        for ($i = 0; $i < 8; ++$i) {
            $code .= self::ALPHABET[$this->random->getInt(0, strlen(self::ALPHABET) - 1)];
        }
        return new Secret(substr($code, 0, 4) . '-' . substr($code, 4));
    }

    /** Calculate the absolute expiration using the configured clock. */
    public function expiresAt(ClientInterface $client, ?Scope $scope = null): \DateTimeImmutable
    {
        return $this->clock->now()->add($this->duration);
    }

    /** Insert one record for both lookup keys. */
    public function save(#[\SensitiveParameter] DeviceAuthorization $authorization): DeviceAuthorization
    {
        $record = StoredDevice::snapshot($authorization);
        $this->rows->atomic(fn() => $this->rows->saveDevice($record));
        return $authorization;
    }

    /** Read the authorization without disclosing its user code. */
    public function getByDeviceCode(#[\SensitiveParameter] string $deviceCode): ?DeviceAuthorization
    {
        return $this->lookup($deviceCode, false);
    }

    /** Read the authorization without disclosing its polling credential. */
    public function getByUserCode(#[\SensitiveParameter] string $userCode): ?DeviceAuthorization
    {
        return $this->lookup($userCode, true);
    }

    /** @return DeviceAuthorization<TClient,TUser>|null */
    private function lookup(#[\SensitiveParameter] string $code, bool $user): ?DeviceAuthorization
    {
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            return null;
        }
        $stored = $this->rows->device(hash('sha256', $code), $user);
        if ($stored === null) {
            return null;
        }
        return $this->hydrate($stored, $user ? DeviceAuthorizationKey::user($code) : DeviceAuthorizationKey::device($code));
    }

    /** @return DeviceAuthorization<TClient,TUser>|null */
    private function hydrate(StoredDevice $record, #[\SensitiveParameter] DeviceAuthorizationKey $key): ?DeviceAuthorization
    {
        $client = $this->clients->get($record->clientId);
        $user = $record->userId === null ? null : $this->users->get($record->userId);
        if ($client?->registration()->id !== $record->clientId || $user?->id() !== $record->userId) {
            return null;
        }
        return new DeviceAuthorization(
            $key->byUserCode ? new Secret('') : $key->code,
            $key->byUserCode ? $key->code : new Secret(''),
            $record->expiresAt,
            $client,
            $record->interval,
            $record->scope,
            $user !== null,
            $user,
            $record->denied,
            $record->lastPolled,
        );
    }

    /** Accept a pending request for this owner exactly once. */
    public function approve(#[\SensitiveParameter] DeviceAuthorizationKey $key, UserInterface $user, ?Scope $scope = null): DeviceAuthorization
    {
        $id = $user->id();
        return $this->change($key, static function (StoredDevice $row) use ($id, $scope): void {
            if ($id === '' || $id === $row->clientId) {
                throw new \InvalidArgumentException('Invalid resource owner');
            }
            $row->userId = $id;
            if ($scope !== null) {
                $row->scope = $scope;
            }
        });
    }

    /** Reject a pending request exactly once. */
    public function deny(#[\SensitiveParameter] DeviceAuthorizationKey $key): DeviceAuthorization
    {
        return $this->change($key, static function (StoredDevice $row): void {
            $row->denied = true;
        });
    }

    /** Save the observation time and the interval for the next poll. */
    public function updateLastPolled(#[\SensitiveParameter] DeviceAuthorizationKey $key, int $intervalSeconds): DeviceAuthorization
    {
        if ($intervalSeconds < 0) {
            throw new \InvalidArgumentException('Invalid polling interval');
        }
        return $this->change($key, static function (StoredDevice $row, \DateTimeImmutable $now) use ($intervalSeconds): void {
            $row->lastPolled = $now;
            $row->interval = $intervalSeconds;
        }, false);
    }

    /**
     * @param \Closure(StoredDevice,\DateTimeImmutable):void $edit
     * @return DeviceAuthorization<TClient,TUser>
     */
    private function change(#[\SensitiveParameter] DeviceAuthorizationKey $key, \Closure $edit, bool $decision = true): DeviceAuthorization
    {
        $hash = hash('sha256', $key->code->expose());
        $byUser = $key->byUserCode;
        $record = $this->rows->atomic(function () use ($hash, $byUser, $edit, $decision): StoredDevice {
            $row = $this->rows->device($hash, $byUser);
            $now = $this->clock->now();
            if ($row === null || ($decision && ($row->denied || $row->userId !== null || Expiry::stored($row->expiresAt, $now)))) {
                throw new \DomainException('Device authorization unavailable');
            }
            $edit($row, $now);
            $this->rows->saveDevice($row, true);
            return $row;
        });
        return $this->hydrate($record, $key) ?? throw new \RuntimeException('Device authorization principal unavailable');
    }

    /** Claim both indexes using the selected lookup key. */
    public function revoke(#[\SensitiveParameter] DeviceAuthorizationKey $key): bool
    {
        $hash = hash('sha256', $key->code->expose());
        $byUser = $key->byUserCode;
        return $this->rows->atomic(fn(): bool => $this->rows->claimDevice($hash, $byUser));
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, Scope, UserInterface};

/** @internal A detached copy containing digests of both credentials. */
final class StoredDevice
{
    private const string TIME = 'Y-m-d\TH:i:s.uP';

    private function __construct(
        public readonly string $deviceHash,
        public readonly string $userHash,
        public readonly string $clientId,
        public readonly \DateTimeImmutable $expiresAt,
        public int $interval,
        public ?Scope $scope,
        public ?string $userId,
        public bool $denied,
        public ?\DateTimeImmutable $lastPolled,
    ) {
        if ($this->userId === '' || $this->userId === $this->clientId) {
            throw new \InvalidArgumentException('Invalid device owner');
        }
    }

    /** @param DeviceAuthorization<ClientInterface,UserInterface> $input */
    public static function snapshot(#[\SensitiveParameter] DeviceAuthorization $input): self
    {
        if ($input->deviceCode->expose() === '' || $input->userCode->expose() === '') {
            throw new \InvalidArgumentException('Both codes are required to save a device authorization');
        }
        return new self(
            hash('sha256', $input->deviceCode->expose()),
            hash('sha256', $input->userCode->expose()),
            $input->client->registration()->id,
            $input->expiresAt,
            $input->intervalSeconds,
            $input->scope,
            $input->user?->id(),
            $input->denied,
            $input->lastPolled,
        );
    }

    public function encode(): string
    {
        $data = (array) $this;
        $data['scope'] = $this->scope === null ? null : (string) $this->scope;
        $data['expiresAt'] = $this->expiresAt->format(self::TIME);
        $data['lastPolled'] = $this->lastPolled?->format(self::TIME);
        return json_encode($data, JSON_THROW_ON_ERROR);
    }

    public static function decode(string $payload, string $deviceHash, string $userHash): self
    {
        $data = json_decode($payload, depth: 4, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || !is_int($data->interval ?? null) || $data->interval < 0 || !is_bool($data->denied ?? null)) {
            throw new \UnexpectedValueException('Malformed device authorization');
        }
        $scope = StoredToken::text($data, 'scope');
        $record = new self(
            $deviceHash,
            $userHash,
            StoredToken::required($data, 'clientId'),
            StoredToken::time(StoredToken::required($data, 'expiresAt')) ?? throw new \UnexpectedValueException('Missing expiry'),
            $data->interval,
            $scope === null ? null : new Scope($scope),
            StoredToken::text($data, 'userId'),
            $data->denied,
            StoredToken::time(StoredToken::text($data, 'lastPolled')),
        );
        if ($record->encode() !== $payload || ($record->denied && $record->userId !== null)) {
            throw new \UnexpectedValueException('Inconsistent device authorization');
        }
        return $record;
    }
}

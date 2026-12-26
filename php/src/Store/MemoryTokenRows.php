<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Synchronous copy-on-write transactions for a single worker. */
final class MemoryTokenRows implements TokenRowsInterface
{
    /** @var array<string,TokenRow> */
    private array $rows = [];
    /** @var array<string,string> Refresh digest to access digest, including retired rows for replay checks. */
    private array $byRefresh = [];
    /** @var array<string,true> */
    private array $blocked = [];
    /** @var array<string,true> */
    private array $forgotten = [];

    public function atomic(#[\SensitiveParameter] \Closure $operation): mixed
    {
        $before = [$this->rows, $this->byRefresh, $this->blocked, $this->forgotten, $this->codes, $this->devices, $this->userCodes];
        try {
            return $operation();
        } catch (\Throwable $e) {
            [$this->rows, $this->byRefresh, $this->blocked, $this->forgotten, $this->codes, $this->devices, $this->userCodes] = $before;
            throw $e;
        }
    }

    public function matching(TokenIndex $index, string $hash): array
    {
        if ($index === TokenIndex::Access) {
            return isset($this->rows[$hash]) ? [$this->rows[$hash]] : [];
        }
        if ($index === TokenIndex::Refresh) {
            $access = $this->byRefresh[$hash] ?? null;
            return $access === null ? [] : [$this->rows[$access]];
        }
        $found = [];
        foreach ($this->rows as $row) {
            if ($index->key($row->token) === $hash && ($index !== TokenIndex::Code || !isset($this->forgotten[$row->token->accessHash]))) {
                $found[] = $row;
            }
        }
        return $found;
    }

    public function insert(StoredToken $token, bool $live): void
    {
        if (isset($this->rows[$token->accessHash]) || ($token->refreshHash !== null && $this->matching(TokenIndex::Refresh, $token->refreshHash) !== [])) {
            throw new \RuntimeException('Credential collision');
        }
        $this->rows[$token->accessHash] = new TokenRow($token, $live);
        if ($token->refreshHash !== null) {
            $this->byRefresh[$token->refreshHash] = $token->accessHash;
        }
    }

    public function retire(string $accessHash, ?\DateTimeImmutable $rotatedAt = null, ?StoredToken $linked = null): bool
    {
        $row = $this->rows[$accessHash] ?? null;
        if ($row === null || !$row->live) {
            return false;
        }
        $this->rows[$accessHash] = new TokenRow($linked ?? $row->token, false, $rotatedAt);
        return true;
    }

    public function forgetCode(string $hash): void
    {
        foreach ($this->matching(TokenIndex::Code, $hash) as $row) {
            $this->forgotten[$row->token->accessHash] = true;
        }
    }

    public function familyBlocked(string $key, bool $block = false): bool
    {
        if ($block) {
            $this->blocked[$key] = true;
        }
        return isset($this->blocked[$key]);
    }

    /** @var array<string,string> */
    private array $codes = [];

    public function code(string $hash): ?string
    {
        return $this->codes[$hash] ?? null;
    }

    public function saveCode(StoredAuthorizationCode $code): void
    {
        if (isset($this->codes[$code->hash])) {
            throw new \RuntimeException('Authorization code collision');
        }
        $this->codes[$code->hash] = $code->payload;
    }

    public function claimCode(string $hash): bool
    {
        if (!isset($this->codes[$hash])) {
            return false;
        }
        unset($this->codes[$hash]);
        return true;
    }

    /** @var array<string,StoredDevice> */
    private array $devices = [];
    /** @var array<string,string> */
    private array $userCodes = [];

    public function device(string $hash, bool $byUserCode): ?StoredDevice
    {
        $record = $this->devices[$byUserCode ? ($this->userCodes[$hash] ?? '') : $hash] ?? null;
        return $record === null ? null : clone $record;
    }

    public function saveDevice(StoredDevice $device, bool $update = false): void
    {
        if (!$update && (isset($this->devices[$device->deviceHash]) || isset($this->userCodes[$device->userHash]))) {
            throw new \RuntimeException('Device authorization collision');
        }
        if ($update && ($this->userCodes[$device->userHash] ?? null) !== $device->deviceHash) {
            throw new \RuntimeException('Missing device authorization');
        }
        $this->devices[$device->deviceHash] = clone $device;
        $this->userCodes[$device->userHash] = $device->deviceHash;
    }

    public function claimDevice(string $hash, bool $byUserCode): bool
    {
        $record = $this->device($hash, $byUserCode);
        if ($record === null) {
            return false;
        }
        unset($this->devices[$record->deviceHash], $this->userCodes[$record->userHash]);
        return true;
    }
}

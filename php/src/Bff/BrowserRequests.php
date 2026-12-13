<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthRequestRecord,Secret};
use Udibo\OAuth2\Store\{AuthRequestStorageInterface,AuthRequestLimits,Database,StoredAuthRequestRecord};

/** @internal The sealed login-state cookie contains hashes and optional encrypted pending records. */
final class BrowserRequests implements BrowserRequestsInterface
{
    /** @var array<string,array{int,?Secret}> */
    private array $rows = [];
    public function __construct(private readonly CookieCipher $cipher, private readonly ClockInterface $clock, private readonly ?AuthRequestStorageInterface $storage, private readonly int $limit, #[\SensitiveParameter] string $cookie)
    {
        $raw = $cipher->open($cookie);
        if ($raw === null) {
            return;
        }
        $data = json_decode($raw->expose(), depth: 5, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass) {
            return;
        }
        $cutoff = Database::ms($clock->now()) - 600000;
        foreach (get_object_vars($data) as $hash => $row) {
            if (is_string($hash) && is_array($row) && is_int($row[0] ?? null) && $row[0] > $cutoff) {
                $this->rows[$hash] = [$row[0],is_string($row[1] ?? null) ? new Secret($row[1]) : null];
            }
        }
    }
    public function cookie(): ?Secret
    {
        while ($this->rows !== []) {
            $data = new \stdClass();
            foreach ($this->rows as $hash => [$time,$payload]) {
                $data->{$hash} = [$time,$payload?->expose()];
            }
            $sealed = $this->cipher->seal(new Secret(json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
            if (strlen($sealed->expose()) <= 3800) {
                return $sealed;
            }
            if (count($this->rows) === 1) {
                throw new SessionCookieTooLarge();
            }
            array_shift($this->rows);
        }
        return null;
    }
    public function get(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $row = $this->rows[AuthRequestLimits::slot($state) ?? ''] ?? null;
        if ($row === null) {
            return null;
        }
        return $row[1] === null ? $this->storage?->get($state) : (new StoredAuthRequestRecord($row[1]))->restore();
    }
    public function set(#[\SensitiveParameter] string $state, #[\SensitiveParameter] AuthRequestRecord $value): void
    {
        $slot = AuthRequestLimits::slot($state) ?? throw new \InvalidArgumentException('Missing state');
        $this->storage?->set($state, $value);
        unset($this->rows[$slot]);
        $this->rows[$slot] = [Database::ms($value->createdAt),$this->storage === null ? StoredAuthRequestRecord::fromRecord($value)->document() : null];
        while (count($this->rows) > $this->limit) {
            array_shift($this->rows);
        }
    }
    public function take(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $slot = AuthRequestLimits::slot($state) ?? '';
        if (!isset($this->rows[$slot])) {
            return null;
        }
        $record = $this->storage === null ? $this->get($state) : $this->storage->take($state);
        unset($this->rows[$slot]);
        return $record;
    }
    public function delete(#[\SensitiveParameter] string $state): void
    {
        $slot = AuthRequestLimits::slot($state) ?? '';
        if (isset($this->rows[$slot])) {
            $this->storage?->delete($state);
        }
        unset($this->rows[$slot]);
    }
    public function clear(): void
    {
        $this->rows = [];
    }
}

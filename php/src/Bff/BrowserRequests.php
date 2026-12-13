<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthRequestRecord,Secret};
use Udibo\OAuth2\Store\{AuthRequestStorageInterface,AuthRequestLimits,Database,StoredAuthRequestRecord};

/** @internal The sealed login-state cookie contains state records or server-side bindings. */
final class BrowserRequests implements BrowserRequestsInterface
{
    /** @var array<string,array{int,?Secret,?Secret}> */
    private array $rows = [];
    public function __construct(private readonly CookieCipher $cipher, private readonly ClockInterface $clock, private readonly ?AuthRequestStorageInterface $storage, private readonly int $limit, #[\SensitiveParameter] string $cookie)
    {
        $data = $cipher->open($cookie);
        if ($data === null) {
            return;
        }
        $cutoff = Database::ms($clock->now()) - 600000;
        foreach (get_object_vars($data) as $key => $row) {
            $state = (string) $key;
            if (!$row instanceof \stdClass || !is_int($row->createdAt ?? null) || $row->createdAt <= $cutoff) {
                continue;
            }
            if ($storage !== null) {
                $this->rows[$state] = [$row->createdAt, null, null];
                continue;
            }
            $slot = AuthRequestLimits::slot($state);
            if ($slot === null) {
                continue;
            }
            $time = $row->createdAt;
            try {
                $row->createdAt = Database::instant($time)->format('Y-m-d\TH:i:s.uP');
                $fields = array_intersect_key(get_object_vars($row), array_flip(['codeVerifier','createdAt','scope','scopeForwarded','returnTo','replacesSession','maxAge']));
                $stored = new StoredAuthRequestRecord(new Secret(json_encode($fields, JSON_THROW_ON_ERROR)));
                $stored->restore();
                $this->rows[$slot] = [$time, $stored->document(), new Secret($state)];
            } catch (\InvalidArgumentException|\UnexpectedValueException|\JsonException) {
                continue;
            }
        }
        uasort($this->rows, static fn(array $a, array $b): int => $a[0] <=> $b[0]);
        $this->rows = array_slice($this->rows, -$limit, preserve_keys: true);
    }
    public function cookie(): ?Secret
    {
        while ($this->rows !== []) {
            $data = new \stdClass();
            foreach ($this->rows as $hash => [$time,$payload,$state]) {
                /** @var \stdClass $row */
                $row = $payload === null ? new \stdClass() : json_decode($payload->expose(), flags: JSON_THROW_ON_ERROR);
                $row->createdAt = $time;
                foreach (['returnTo', 'scope', 'replacesSession'] as $field) {
                    if (!isset($row->$field)) {
                        unset($row->$field);
                    }
                }
                $data->{$state?->expose() ?? $hash} = $row;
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
        $this->rows[$slot] = [Database::ms($value->createdAt),$this->storage === null ? StoredAuthRequestRecord::fromRecord($value)->document() : null, $this->storage === null ? new Secret($state) : null];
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

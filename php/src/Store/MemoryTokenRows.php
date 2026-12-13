<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Synchronous copy-on-write transactions for a single worker. */
final class MemoryTokenRows implements TokenRowsInterface
{
    /** @var array<string,TokenRow> */
    private array $rows = [];
    /** @var array<string,true> */
    private array $blocked = [];
    /** @var array<string,true> */
    private array $forgotten = [];

    public function atomic(#[\SensitiveParameter] \Closure $operation): mixed
    {
        $before = [$this->rows, $this->blocked, $this->forgotten];
        try {
            return $operation();
        } catch (\Throwable $e) {
            [$this->rows, $this->blocked, $this->forgotten] = $before;
            throw $e;
        }
    }

    public function matching(TokenIndex $index, string $hash): array
    {
        if ($index === TokenIndex::Access) {
            return isset($this->rows[$hash]) ? [$this->rows[$hash]] : [];
        }
        if ($index === TokenIndex::Code && isset($this->forgotten[$hash])) {
            return [];
        }
        $found = [];
        foreach ($this->rows as $row) {
            if ($index->key($row->token) === $hash) {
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
        $this->forgotten[$hash] = true;
    }

    public function familyBlocked(string $key, bool $block = false): bool
    {
        if ($block) {
            $this->blocked[$key] = true;
        }
        return isset($this->blocked[$key]);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** @internal Keep byte strings distinct from text and empty maps distinct from arrays. */
final readonly class CborValue
{
    /** @param array<string,self> $entries */
    public function __construct(public int $major, public string|int|null $value = null, private array $entries = []) {}
    public function get(int|string $label): self
    {
        return $this->entries[(is_int($label) ? 'i' : 's') . $label] ?? throw new \InvalidArgumentException('Missing CBOR field');
    }
    public function bytes(): string
    {
        if ($this->major !== 2 || !is_string($this->value)) {
            throw new \InvalidArgumentException('Expected byte string');
        }
        return $this->value;
    }
}

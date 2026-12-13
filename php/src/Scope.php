<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Immutable ordered set of RFC 6749 scope tokens. */
final readonly class Scope implements \Stringable, \JsonSerializable
{
    /** @var list<string> Tokens in first-seen order. */
    public array $tokens;

    /** Parse a single-space-delimited scope. Invalid syntax raises InvalidArgumentException. */
    public function __construct(string $scope = '')
    {
        $tokens = $scope === '' ? [] : explode(' ', $scope);
        foreach ($tokens as $token) {
            if (preg_match('/^[\x21\x23-\x5b\x5d-\x7e]+$/D', $token) !== 1) {
                throw new \InvalidArgumentException('Invalid scope syntax');
            }
        }
        $this->tokens = array_values(array_unique($tokens, SORT_STRING));
    }

    /** Whether every requested token is present, with exact casing. */
    public function contains(self $required): bool
    {
        return array_diff($required->tokens, $this->tokens) === [];
    }

    /** Compare as sets regardless of order. */
    public function equals(self $other): bool
    {
        return count($this->tokens) === count($other->tokens) && $this->contains($other);
    }

    /** Append new tokens in encounter order. */
    public function union(self $other): self
    {
        return new self(implode(' ', [...$this->tokens, ...$other->tokens]));
    }

    /** Return shared tokens in this scope's order. */
    public function intersection(self $other): self
    {
        return new self(implode(' ', array_intersect($this->tokens, $other->tokens)));
    }

    /** Return tokens missing from the other scope. */
    public function difference(self $other): self
    {
        return new self(implode(' ', array_diff($this->tokens, $other->tokens)));
    }

    /** Check a resource requirement. Only nonempty operands reach a custom policy.
     * @param null|callable(self,self):bool $policy
     */
    public function satisfiedBy(?self $granted, ?callable $policy = null): bool
    {
        return $this->tokens === [] || ($granted !== null && $granted->tokens !== []
            && ($policy === null ? $granted->contains($this) : $policy($granted, $this) === true));
    }

    /** Format the canonical scope string. */
    public function __toString(): string
    {
        return implode(' ', $this->tokens);
    }

    /** Serialize as the OAuth scope string. */
    public function jsonSerialize(): string
    {
        return (string) $this;
    }
}

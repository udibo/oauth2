<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** A credential with explicit access and redacted text, debug and JSON output. */
final readonly class Secret implements \Stringable, \JsonSerializable
{
    /** Never valid as a credential or lookup key. */
    public const string PLACEHOLDER = '[REDACTED]';

    /** @var \Closure():\SensitiveParameterValue */
    private \Closure $value;
    private string $redacted;

    /** Generate a fresh unpadded base64url token. The size counts bytes before encoding. */
    public static function randomToken(int $bytes = 32, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): self
    {
        if ($bytes < 1 || $bytes > 65536) {
            throw new \InvalidArgumentException('Expected between 1 and 65536 random bytes');
        }
        return new self(sodium_bin2base64((new \Random\Randomizer($engine))->getBytes($bytes), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING));
    }

    /** Wrap bytes, including empty protocol fields that must fail authentication. */
    public function __construct(#[\SensitiveParameter] string $value)
    {
        if ($value === self::PLACEHOLDER) {
            throw new \InvalidArgumentException('Reserved credential value');
        }
        $wrapped = new \SensitiveParameterValue($value);
        $this->value = static fn(): \SensitiveParameterValue => $wrapped;
        $this->redacted = self::PLACEHOLDER;
    }

    /** Reveal the raw value only at a trusted storage or wire boundary. */
    public function expose(): string
    {
        $raw = ($this->value)()->getValue();
        return is_string($raw) ? $raw : throw new \LogicException('Invalid secret storage');
    }

    /** Compare presented bytes in constant time, refusing empty or redacted input. */
    public function matches(#[\SensitiveParameter] string $presented): bool
    {
        return $presented !== '' && $presented !== self::PLACEHOLDER
            && hash_equals($this->expose(), $presented);
    }

    /** Return a placeholder for string interpolation. */
    public function __toString(): string
    {
        return $this->redacted;
    }

    /** Redact credentials in generic JSON encoders. */
    public function jsonSerialize(): string
    {
        return $this->redacted;
    }

    /** @return array{value:string} Safe diagnostic fields. */
    public function __debugInfo(): array
    {
        return ['value' => self::PLACEHOLDER];
    }

    /** @return array{value:string} Serialize only a placeholder. */
    public function __serialize(): array
    {
        return $this->__debugInfo();
    }

    /** A serialized placeholder cannot be restored as a credential.
     * @param array<array-key,mixed> $data
     */
    public function __unserialize(array $data): never
    {
        throw new \LogicException('A secret cannot be restored from diagnostic data');
    }
}

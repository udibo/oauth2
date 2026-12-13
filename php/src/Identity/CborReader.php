<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** @internal Bounded definite-length CBOR for WebAuthn. Skip unneeded array and simple values. */
final class CborReader
{
    private int $position = 0;
    public function __construct(private readonly string $data, private readonly bool $minimal = true) {}
    public function position(): int
    {
        return $this->position;
    }
    public function finish(): void
    {
        if ($this->position !== strlen($this->data)) {
            throw new \InvalidArgumentException('Trailing bytes');
        }
    }
    public function take(int $size): string
    {
        if ($size < 0 || $size > strlen($this->data) - $this->position) {
            throw new \InvalidArgumentException('Invalid size');
        }
        $bytes = substr($this->data, $this->position, $size);
        $this->position += $size;
        return $bytes;
    }
    public function item(int $depth = 0): CborValue
    {
        if ($depth > 16) {
            throw new \InvalidArgumentException('Too deeply nested');
        }
        $head = ord($this->take(1));
        $major = $head >> 5;
        $info = $head & 31;
        if ($major === 7) {
            if (!$this->minimal && $info >= 25 && $info <= 27) {
                $this->take(1 << ($info - 24));
            } elseif ($info < 20 || $info > 23) {
                throw new \InvalidArgumentException('Invalid simple value');
            }
            return new CborValue(7);
        }
        if ($major === 6 || $info > 27) {
            throw new \InvalidArgumentException('Unsupported CBOR head');
        }
        $n = $info;
        if ($info >= 24) {
            $raw = $this->take(1 << ($info - 24));
            $n = 0;
            foreach (str_split($raw) as $byte) {
                $n = ($n << 8) | ord($byte);
            }
            if ($this->minimal && ($n < [24,256,65536,4294967296][$info - 24] || $n > 9007199254740991)) {
                throw new \InvalidArgumentException('Nonminimal or oversized argument');
            }
        }
        if ($major < 2) {
            // Lenient attestation may contain unsigned arguments outside PHP's signed range.
            if ($n < 0) {
                return new CborValue($major, 'wide' . $major . bin2hex(pack('J', $n)));
            }
            return new CborValue($major, $major === 0 ? $n : -1 - $n);
        }
        if ($major < 4) {
            $value = $this->take($n);
            if ($major === 3 && !mb_check_encoding($value, $this->minimal ? 'ASCII' : 'UTF-8')) {
                throw new \InvalidArgumentException('Invalid text');
            }
            return new CborValue($major, $value);
        }
        if ($n < 0 || $n > 64) {
            throw new \InvalidArgumentException('Too many items');
        }
        $entries = [];
        for ($i = 0;$i < $n;++$i) {
            $item = $this->item($depth + 1);
            if ($major === 5) {
                $prefix = match ($item->major) {
                    0,1 => 'i',3 => 's',default => throw new \InvalidArgumentException('Invalid map label'),
                };
                $key = $prefix . $item->value;
                if (isset($entries[$key])) {
                    throw new \InvalidArgumentException('Duplicate label');
                }
                $entries[$key] = $this->item($depth + 1);
            }
        }
        return new CborValue($major, entries: $entries);
    }
}

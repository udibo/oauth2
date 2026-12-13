<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** @internal Parsed WebAuthn authenticator data before ceremony checks. */
final readonly class AuthenticatorData
{
    private function __construct(public string $rpHash, public int $flags, public int $counter, public string $aaguid, public string $credentialId, public string $publicKey) {}
    public static function parse(string $bytes): self
    {
        $reader = new CborReader($bytes);
        $hash = $reader->take(32);
        $flags = ord($reader->take(1));
        $counter = (int) hexdec(bin2hex($reader->take(4)));
        $aaguid = $id = $key = '';
        if (($flags & 64) !== 0) {
            $hex = bin2hex($reader->take(16));
            $aaguid = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
            $id = $reader->take((int) hexdec(bin2hex($reader->take(2))));
            $offset = $reader->position();
            $reader->item();
            $key = substr($bytes, $offset, $reader->position() - $offset);
        }
        if (($flags & 128) !== 0 && $reader->item()->major !== 5) {
            throw new \InvalidArgumentException('Expected extensions map');
        }
        $reader->finish();
        return new self($hash, $flags, $counter, $aaguid, $id, $key);
    }
    public function has(int $mask): bool
    {
        return ($this->flags & $mask) !== 0;
    }
}

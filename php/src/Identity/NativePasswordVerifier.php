<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/**
 * @internal Optional Linux migration adapter for Argon2 PHC records and RFC 7914 scrypt.
 * Select one algorithm at construction. Requires ext-ffi and the corresponding native library.
 */
abstract readonly class NativePasswordVerifier implements LegacyPasswordVerifierInterface
{
    private \FFI $library;
    private LegacyVerificationLimit $slots;
    protected function __construct(private bool $scrypt, private string $id, private int $memoryLimit, private int $iterations, private int $parallelism, int $maxConcurrent)
    {
        $this->slots = new LegacyVerificationLimit($maxConcurrent);
        if ($id === '' || $memoryLimit < 1 || $memoryLimit > ($scrypt ? 268435456 : 262144) || $iterations < 1 || $iterations > 10 || $parallelism < 1 || $parallelism > ($scrypt ? 4 : 16)) {
            throw new \InvalidArgumentException('Invalid password import limits or audit label');
        }
        try {
            $this->library = $scrypt
                ? \FFI::cdef('int EVP_PBE_scrypt(const char *, size_t, const char *, size_t, uint64_t, uint64_t, uint64_t, uint64_t, char *, size_t);', 'libcrypto.so.3')
                : \FFI::cdef('int argon2_hash(uint32_t, uint32_t, uint32_t, const char *, size_t, const char *, size_t, char *, size_t, char *, size_t, int, uint32_t);', 'libargon2.so.1');
        } catch (\Throwable) {
            throw new \RuntimeException('Password migration requires ext-ffi with permission to load ' . ($scrypt ? 'libcrypto.so.3' : 'libargon2.so.1'));
        }
    }
    /** Label included in the upgrade event. */
    public function id(): string
    {
        return $this->id;
    }
    /** Reject malformed inputs and excessive costs before calling the provider. */
    public function canVerify(#[\SensitiveParameter] Secret $stored): bool
    {
        return $this->parse($stored) !== null;
    }
    /** Compare a password against the imported credential. Empty passwords never authenticate. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        return $password->expose() !== '' && $this->slots->run(fn(): bool => $this->matchesHash($password, $stored));
    }
    /** @return null|array{int,int,int,int,int,string,string} */
    private function parse(#[\SensitiveParameter] Secret $stored): ?array
    {
        $text = $stored->expose();
        if (strlen($text) > 2048 || preg_match('~^\$(argon2i|argon2d|argon2id|scrypt)\$(?:v=(16|19)\$)?([^$]+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$~D', $text, $parts) !== 1) {
            return null;
        }
        [,$kind,$version,$params,$encodedSalt,$encodedHash] = $parts;
        if (($kind === 'scrypt') !== $this->scrypt || ($this->scrypt && $version !== '')) {
            return null;
        }
        $salt = base64_decode($encodedSalt, true);
        $hash = base64_decode($encodedHash, true);
        if ($salt === false || $hash === false || strlen($salt) > 1024 || (!$this->scrypt && strlen($salt) < 8) || strlen($hash) < 16 || strlen($hash) > 64
            || rtrim(base64_encode($salt), '=') !== $encodedSalt || rtrim(base64_encode($hash), '=') !== $encodedHash) {
            return null;
        }
        $values = [];
        foreach (explode(',', $params) as $entry) {
            if (preg_match('/^(ln|m|p|r|t)=([1-9][0-9]{0,9})$/D', $entry, $pair) !== 1 || isset($values[$pair[1]]) || (int) $pair[2] > 4294967295) {
                return null;
            }
            $values[$pair[1]] = (int) $pair[2];
        }
        $p = $values['p'] ?? 0;
        if (count($values) !== 3 || $p < 1 || $p > $this->parallelism) {
            return null;
        }
        if ($this->scrypt) {
            $log = $values['ln'] ?? 0;
            $r = $values['r'] ?? 0;
            // The 256 MiB ceiling excludes N >= 2^21 even at r=1.
            if ($log < 1 || $log > 20 || $log >= 16 * $r || $r > intdiv(intdiv($this->memoryLimit, 128), (1 << $log) + $p + 1)) {
                return null;
            }
            return [1 << $log,$r,$p,0,0,$salt,$hash];
        }
        $m = $values['m'] ?? 0;
        $t = $values['t'] ?? 0;
        if ($m < 8 * $p || $m > $this->memoryLimit || $t < 1 || $t > $this->iterations) {
            return null;
        }
        return [$t,$m,$p,match ($kind) {
            'argon2d' => 0,'argon2i' => 1,'argon2id' => 2,default => throw new \LogicException('Unexpected algorithm'),
        },$version === '19' ? 19 : 16,$salt,$hash];
    }
    private function matchesHash(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        $record = $this->parse($stored);
        if ($record === null) {
            return false;
        }
        [$a,$b,$p,$type,$version,$salt,$expected] = $record;
        $size = strlen($expected);
        $input = $password->expose();
        $buffer = $this->library->new('char[64]');
        try {
            $success = $this->scrypt
                ? $this->library->EVP_PBE_scrypt($input, strlen($input), $salt, strlen($salt), $a, $b, $p, $this->memoryLimit, $buffer, $size) === 1
                : $this->library->argon2_hash($a, $b, $p, $input, strlen($input), $salt, strlen($salt), $buffer, $size, null, 0, $type, $version) === 0;
            if (!$success) {
                throw new PasswordNotCheckedException('Password provider unavailable');
            }
            return hash_equals($expected, \FFI::string($buffer, $size));
        } finally {
            \FFI::memset($buffer, 0, 64);
        }
    }
}

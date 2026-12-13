<?php

declare(strict_types=1);
use Udibo\OAuth2\Identity\{Argon2Verifier,ScryptVerifier};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{LegacyVerificationLimit,BcryptVerifier,PasswordNotCheckedException};
use Udibo\OAuth2\Secret;

final class LegacyProviderTest extends TestCase
{
    public function testInvalidProviderLimits(): void
    {
        foreach ([static fn() => new LegacyVerificationLimit(0),static fn() => new BcryptVerifier(3),static fn() => new ScryptVerifier(maxMemoryBytes: 0),static fn() => new Argon2Verifier(maxIterations: 11)] as $create) {
            try {
                $create();
                self::fail('Expected invalid configuration');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
    public function testUnavailableExtensionNamesRequiredDependency(): void
    {
        $process = proc_open([PHP_BINARY,'-n','-d','ffi.enable=false','-r', <<<'CODE'
require "vendor/autoload.php";
try {
    new Udibo\OAuth2\Identity\ScryptVerifier();
} catch (RuntimeException $e) {
    exit(str_contains($e->getMessage(),'ext-ffi') && str_contains($e->getMessage(),'libcrypto.so.3') ? 0 : 2);
}
exit(1);
CODE
        ], [], $pipes, __DIR__ . '/..');
        self::assertSame(0, proc_close($process));
    }
    public function testBoundedPhcParser(): void
    {
        $scrypt = new ScryptVerifier();
        $argon = new Argon2Verifier();
        $data = json_decode(file_get_contents('../conformance/vectors/legacy-password-hashes.json'), flags: JSON_THROW_ON_ERROR);
        $s = $data->scrypt[0]->hash;
        $a = $data->argon2[0]->hash;
        foreach (['',$a,str_repeat('x', 2049),str_replace('ln=10', 'v=19$ln=10', $s),str_replace('ln=10', 'ln=01', $s),str_replace('ln=10', 'ln=10,ln=10', $s),str_replace('ln=10', 'ln=63', $s),str_replace('ln=10', 'ln=4294967296', $s),str_replace('r=8', 'r=4000000', $s),str_replace('p=1', 'p=5', $s),$s . '=',$s . str_repeat('a', 90)] as $value) {
            self::assertFalse($scrypt->canVerify(new Secret($value)));
        }
        self::assertFalse($argon->canVerify(new Secret(preg_replace('/m=[0-9]+/', 'm=1', $a))));
        self::assertFalse($argon->verify(new Secret('x'), new Secret('bad')));
        self::assertFalse((new Argon2Verifier(maxMemoryKiB: 10))->canVerify(new Secret($a)));
        self::assertFalse((new ScryptVerifier(maxMemoryBytes: 1))->canVerify(new Secret($s)));
    }
    public function testSuspendedAdapterHoldsSlotUntilReturn(): void
    {
        $limit = new LegacyVerificationLimit(1);
        $check = fn() => $limit->run(static function (): bool {
            if (Fiber::getCurrent() !== null) {
                Fiber::suspend();
            }
            return true;
        });
        $fiber = new Fiber($check);
        $fiber->start();
        try {
            $check();
            self::fail('Expected no free slot');
        } catch (PasswordNotCheckedException) {
            self::assertTrue($fiber->isSuspended());
        }
        $fiber->resume();
        self::assertTrue($check());
        try {
            $limit->run(static fn() => throw new RuntimeException());
        } catch (RuntimeException) {
            self::assertTrue($check());
        }
    }
}

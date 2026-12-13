<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Crypto\{Jwk, SigningKey, VerificationKey};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/VectorRows.php';

final class JwsTest extends TestCase
{
    private function publicKey(stdClass $jwk): VerificationKey
    {
        $copy = clone $jwk;
        unset($copy->d, $copy->dp, $copy->dq, $copy->p, $copy->q, $copy->qi);
        return new VerificationKey($copy, $copy->alg);
    }

    public static function signAndVerifyRows(): iterable
    {
        foreach (VectorRows::load('jws', 'sign', 'verify') as $id => [$row, $operation, $suite]) {
            yield $id => [$row, $operation, $suite];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('signAndVerifyRows')]
    public function testSignAndVerify(stdClass $row, string $operation, stdClass $suite): void
    {
        if ($operation === 'sign') {
            $signer = new SigningKey($suite->keys->{$row->key});
            self::assertSame($row->token, $signer->sign($row->payload, $row->header->typ)->expose());
            return;
        }
        $clock = new ManualClock(new DateTimeImmutable('@' . $suite->now));
        $verifier = $this->publicKey($suite->keys->{$row->key});
        $jwt = new Secret($row->token);
        self::assertSame($row->signature_valid, $verifier->verify($jwt, $clock) !== null, $row->name);
        self::assertSame($row->accepted, $verifier->accessToken($jwt, $clock, $suite->issuer, $suite->audience) !== null, $row->name);
    }

    public function testEs256RoundTrip(): void
    {
        $suite = VectorRows::read('jws');
        $clock = new ManualClock(new DateTimeImmutable('@' . $suite->now));
        $jwk = $suite->keys->{'es256-a'};
        $token = (new SigningKey($jwk))->sign($suite->sign[0]->payload);
        self::assertEquals($suite->sign[0]->payload, $this->publicKey($jwk)->verify($token, $clock));
    }

    public static function thumbprintsRows(): iterable
    {
        foreach (VectorRows::load('jwk-thumbprint', 'cases') as $id => [$row]) {
            yield $id => [$row];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('thumbprintsRows')]
    public function testThumbprints(stdClass $row): void
    {
        try {
            $hash = Jwk::thumbprint($row->jwk);
            self::assertSame($row->thumbprint, $hash);
        } catch (InvalidArgumentException) {
            self::assertTrue($row->error);
        }
    }
}

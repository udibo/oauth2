<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Crypto\{Jwk, SigningKey, VerificationKey};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class JwsTest extends TestCase
{
    private function data(string $name): stdClass
    {
        return json_decode(file_get_contents("../conformance/vectors/$name.json"), flags: JSON_THROW_ON_ERROR);
    }

    private function publicKey(stdClass $jwk): VerificationKey
    {
        $copy = clone $jwk;
        unset($copy->d, $copy->dp, $copy->dq, $copy->p, $copy->q, $copy->qi);
        return new VerificationKey($copy, $copy->alg);
    }

    public function testSignAndVerify(): void
    {
        $suite = $this->data('jws');
        $clock = new ManualClock(new DateTimeImmutable('@' . $suite->now));
        foreach ($suite->sign as $row) {
            $signer = new SigningKey($suite->keys->{$row->key});
            self::assertSame($row->token, $signer->sign($row->payload, $row->header->typ)->expose());
        }
        foreach ($suite->verify as $row) {
            $verifier = $this->publicKey($suite->keys->{$row->key});
            $jwt = new Secret($row->token);
            self::assertSame($row->signature_valid, $verifier->verify($jwt, $clock) !== null, $row->name);
            self::assertSame($row->accepted, $verifier->accessToken($jwt, $clock, $suite->issuer, $suite->audience) !== null, $row->name);
        }
        $jwk = $suite->keys->{'es256-a'};
        $token = (new SigningKey($jwk))->sign($suite->sign[0]->payload);
        self::assertEquals($suite->sign[0]->payload, $this->publicKey($jwk)->verify($token, $clock));
    }

    public function testThumbprints(): void
    {
        foreach ($this->data('jwk-thumbprint')->cases as $row) {
            try {
                $hash = Jwk::thumbprint($row->jwk);
                self::assertSame($row->thumbprint, $hash);
            } catch (InvalidArgumentException) {
                self::assertTrue($row->error);
            }
        }
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\Crypto\{SigningKey,VerificationKey};
use Udibo\OAuth2\Secret;

/** Immutable key ring. Put the active key first and retain prior public keys through token expiry. */
final readonly class SigningKeys
{
    /** @var array<string,SigningKey> */
    private array $signers;
    /** @var list<\stdClass> */
    private array $published;

    /**
     * @param non-empty-list<\stdClass|SigningKey> $private Ordered private JWKs.
     * @param list<\stdClass|SigningKey> $previous Verification keys kept during rotation.
     */
    public function __construct(#[\SensitiveParameter] array $private, #[\SensitiveParameter] array $previous = [])
    {
        $seen = $published = $signers = [];
        foreach ([...$private,...$previous] as $index => $input) {
            $signer = null;
            if ($index < count($private)) {
                $signer = $input instanceof SigningKey ? $input : new SigningKey($input);
                $input = $signer;
            }
            if ($input instanceof SigningKey) {
                $input = $input->publicJwk();
            }
            $kid = $input->kid ?? \Udibo\OAuth2\Crypto\Jwk::thumbprint($input);
            $alg = $input->alg ?? (($input->kty ?? null) === 'RSA' ? 'RS256' : 'ES256');
            if ($signer === null && is_string($kid) && isset($seen[$kid])) {
                continue;
            }
            if (!is_string($kid) || $kid === '' || isset($seen[$kid]) || !is_string($alg)) {
                throw new \InvalidArgumentException('Each key needs a distinct kid and algorithm');
            }
            $seen[$kid] = true;
            if ($signer !== null) {
                if (isset($signers[$alg])) {
                    throw new \InvalidArgumentException('Repeated current signing algorithm');
                }
                $signers[$alg] = $signer;
            }
            $fields = ['kid' => $kid,'alg' => $alg];
            foreach (['kid','alg','kty','crv','x','y','n','e','pub'] as $name) {
                if (is_string($input->$name ?? null)) {
                    $fields[$name] = $input->$name;
                }
            }
            $key = (object) ($fields + ['use' => 'sig']);
            new VerificationKey($key, $alg);
            $published[] = $key;
        }
        if ($signers === []) {
            throw new \InvalidArgumentException('A signing key is required');
        }
        $this->signers = $signers;
        $this->published = $published;
    }

    /** @return list<string> Algorithms available for issuance, in preference order. */
    public function algorithms(): array
    {
        return array_keys($this->signers);
    }

    /** @return list<\stdClass> Public material only. */
    public function publicKeys(): array
    {
        return array_map(static fn(\stdClass $key): \stdClass => clone $key, $this->published);
    }

    /**
     * @internal
     * @return array{string,string}|null Verified client identifier and subject.
     */
    public function logoutHint(#[\SensitiveParameter] string $raw, \Psr\Clock\ClockInterface $clock, string $issuer): ?array
    {
        try {
            $header = json_decode(\Udibo\OAuth2\Crypto\Jwk::decode(explode('.', $raw, 2)[0]), depth: 32, flags: JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|\JsonException) {
            return null;
        }
        if (!$header instanceof \stdClass || ($header->typ ?? null) !== 'JWT') {
            return null;
        }
        foreach ($this->published as $key) {
            if (($header->kid ?? null) !== $key->kid || ($header->alg ?? null) !== $key->alg) {
                continue;
            }
            $claims = (new VerificationKey($key, $key->alg))->verify(new Secret($raw), $clock);
            if ($claims !== null && ($claims->iss ?? null) === $issuer && is_string($claims->aud ?? null) && is_string($claims->sub ?? null)
                && $claims->sub !== '' && is_int($claims->exp ?? null) && is_int($claims->iat ?? null)) {
                return [$claims->aud,$claims->sub];
            }
        }
        return null;
    }

    /** Sign a compact JWS with the first active key matching the requested algorithm. */
    public function sign(#[\SensitiveParameter] \stdClass $claims, string $type = 'JWT', ?string $algorithm = null): Secret
    {
        $signer = $this->signers[$algorithm ?? array_key_first($this->signers)] ?? throw new \InvalidArgumentException('No active key for algorithm');
        return $signer->sign($claims, $type);
    }
}

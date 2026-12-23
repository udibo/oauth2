<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\{Passkey,PasskeyChallenge};

/** @internal Verification of browser JSON and signed authenticator data. */
final readonly class WebAuthn
{
    public function __construct(private PasskeyRelyingParty $rp, private PasskeyChallenge $challenge, private bool $requireVerification) {}
    private static function check(bool $valid): void
    {
        if (!$valid) {
            throw new \InvalidArgumentException('Invalid WebAuthn response');
        }
    }
    private static function decode(mixed $field): string
    {
        if (!is_string($field) || strlen($field) > 65536) {
            throw new \InvalidArgumentException('Invalid WebAuthn field');
        }
        return Jwk::decode($field);
    }
    private static function truthy(mixed $value): bool
    {
        return !in_array($value, [null,false,'',0,0.0], true);
    }
    // After JSON validation only strings followed by a colon are object keys.
    // Compare their unescaped forms in a separate set for every nested object.
    private static function checkMembers(string $json): void
    {
        $sets = [];
        $depth = 0;
        for ($i = 0,$n = strlen($json);$i < $n;++$i) {
            if ($json[$i] === '{') {
                $sets[++$depth] = [];
            } elseif ($json[$i] === '}') {
                unset($sets[$depth--]);
            } elseif ($json[$i] === '"') {
                $start = $i;
                while ($json[++$i] !== '"') {
                    if ($json[$i] === '\\') {
                        ++$i;
                    }
                }
                $next = $i + 1 + strspn($json, " \r\n\t", $i + 1);
                if (($json[$next] ?? '') === ':') {
                    $key = json_decode(substr($json, $start, $i - $start + 1), flags: JSON_THROW_ON_ERROR);
                    if (!is_string($key) || isset($sets[$depth][$key])) {
                        throw new \InvalidArgumentException('Invalid JSON key');
                    }
                    $sets[$depth][$key] = true;
                }
            }
        }
    }
    private function client(\stdClass $credential, \stdClass $inner, bool $creating): string
    {
        self::check(($credential->type ?? null) === 'public-key' && is_string($credential->id ?? null) && $credential->id !== '' && $credential->id === ($credential->rawId ?? null));
        $json = self::decode($inner->clientDataJSON ?? null);
        $client = json_decode($json, flags: JSON_THROW_ON_ERROR);
        if (!$client instanceof \stdClass) {
            throw new \InvalidArgumentException("Expected client data object");
        }
        self::checkMembers($json);
        self::check(($client->type ?? null) === ($creating ? 'webauthn.create' : 'webauthn.get') && ($client->challenge ?? null) === $this->challenge->challenge && in_array($client->origin ?? null, [...$this->rp->origins, ...$this->rp->relatedOrigins], true));
        $cross = self::truthy($client->crossOrigin ?? null);
        $top = $client->topOrigin ?? null;
        if ($cross || self::truthy($top)) {
            self::check($cross && in_array($top, $this->rp->topOrigins, true));
        }
        if (self::truthy($client->tokenBinding ?? null)) {
            self::check($client->tokenBinding instanceof \stdClass && in_array($client->tokenBinding->status ?? null, ['present','supported',$creating ? 'not-supported' : 'notSupported'], true));
        }
        return $json;
    }
    private function authenticator(string $bytes): AuthenticatorData
    {
        $data = AuthenticatorData::parse($bytes);
        self::check(hash_equals(hash('sha256', $this->rp->id, true), $data->rpHash) && $data->has(1) && (!$this->requireVerification || $data->has(4)) && (!$data->has(16) || $data->has(8)));
        return $data;
    }
    /** @param list<PasskeyAlgorithm> $allowed
     * @return array{AuthenticatorData,list<string>}
     */
    public function registration(\stdClass $credential, array $allowed): array
    {
        $inner = $credential->response ?? null;
        if (!$inner instanceof \stdClass) {
            throw new \InvalidArgumentException('Missing response');
        }
        $this->client($credential, $inner, true);
        $reader = new CborReader(self::decode($inner->attestationObject ?? null), false);
        $map = $reader->item();
        $reader->finish();
        self::check($map->get('fmt')->major === 3 && $map->get('attStmt')->major === 5);
        $data = $this->authenticator($map->get('authData')->bytes());
        self::check($data->credentialId !== '' && strlen($data->credentialId) <= 1023 && $credential->id === Jwk::encode($data->credentialId));
        self::check(in_array(CoseKey::read($data->publicKey)->algorithm, $allowed, true));
        $transports = property_exists($inner, 'transports') ? $inner->transports : [];
        if (!is_array($transports) || !array_is_list($transports)) {
            throw new \InvalidArgumentException('Invalid transports');
        }
        $hints = [];
        foreach ($transports as $hint) {
            if (!is_string($hint)) {
                throw new \InvalidArgumentException('Invalid transport');
            }
            if ($hint !== '' && strlen($hint) <= 32 && count($hints) < 8) {
                $hints[] = $hint;
            }
        }
        return [$data,$hints];
    }
    public function assertion(\stdClass $credential, Passkey $key): AuthenticatorData
    {
        $inner = $credential->response ?? null;
        if (!$inner instanceof \stdClass) {
            throw new \InvalidArgumentException('Missing response');
        }
        self::check(!property_exists($inner, 'userHandle') || $inner->userHandle === '' || $inner->userHandle === Jwk::encode($key->userId));
        $json = $this->client($credential, $inner, false);
        $bytes = self::decode($inner->authenticatorData ?? null);
        $data = $this->authenticator($bytes);
        self::check($data->has(8) === $key->multiDevice && CoseKey::read($key->publicKey)->verify($bytes . hash('sha256', $json, true), self::decode($inner->signature ?? null)));
        return $data;
    }
}

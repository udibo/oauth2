<?php

declare(strict_types=1);

use Nyholm\Psr7\Response;
use Udibo\HttpError\HttpError;
use Udibo\OAuth2\{BasicAuth, Scope, RedirectUri, Text, ResourceIndicator, NetworkAddress};
use Udibo\OAuth2\Crypto\{Password, VerificationKey, Jwk};
use Udibo\OAuth2\Identity\{AuthenticatorData,CborReader};
use Udibo\OAuth2\{Secret,OAuth2Error,ErrorCode};
use Udibo\OAuth2\Resource\DpopVerifier;
use Udibo\OAuth2\Store\MemoryDpopReplayStore;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';

$end = hrtime(true) + (int) ($argv[1] ?? 30) * 1_000_000_000;
$random = new Random\Randomizer();
$count = 0;
$jwk = json_decode(file_get_contents('../conformance/vectors/jws.json'), flags: JSON_THROW_ON_ERROR)->keys->{'es256-a'};
unset($jwk->d);
$key = new VerificationKey($jwk, 'ES256');
$clock = new ManualClock(new DateTimeImmutable('@0'));
$proofs = new DpopVerifier($clock, new MemoryDpopReplayStore($clock));
$proofHeader = Jwk::encode(json_encode(['alg' => 'ES256', 'typ' => 'dpop+jwt', 'jwk' => $jwk], JSON_THROW_ON_ERROR));
$header = Jwk::encode('{"alg":"ES256"}');
do {
    $input = $random->getBytes($random->getInt(1, 512));
    // Exercise both arbitrary JSON bytes and well-formed documents with varied member types.
    $bytes = Jwk::encode($input);
    $field = $random->getInt(0, 4);
    $member = [$bytes, $random->getInt(0, 65535), [], new stdClass(), null][$field];
    $problem = json_encode(['type' => 'about:blank','status' => 400,'detail' => $member,'info' => (object) ['0' => $member]], JSON_THROW_ON_ERROR);
    foreach ([$input,$problem] as $body) {
        $error = HttpError::fromResponse(new Response(400, ['Content-Type' => 'application/problem+json'], $body));
        json_encode($error, JSON_THROW_ON_ERROR);
    }
    $variable = clone $jwk;
    $name = ['x','y','alg','use','key_ops','kty','crv'][$random->getInt(0, 6)];
    $variable->$name = $member;
    try {
        new VerificationKey($variable, 'ES256');
    } catch (InvalidArgumentException) {
        // Invalid public key material is a documented construction error.
    }
    foreach ([$input, Jwk::encode($input) . '.e30.AA', $proofHeader . '.' . Jwk::encode($input) . '.' . Jwk::encode($input)] as $proof) {
        if ($proof === Secret::PLACEHOLDER) {
            continue;
        }
        try {
            $proofs->verify(new Secret($proof), 'GET', 'https://api.example/items');
        } catch (OAuth2Error $error) {
            if ($error->error !== ErrorCode::InvalidDpopProof) {
                throw $error;
            }
        }
    }
    foreach ([true,false] as $strict) {
        try {
            $reader = new CborReader($input, $strict);
            $reader->item();
            $reader->finish();
        } catch (InvalidArgumentException) {
            // A malformed or unsupported item is a normal refusal.
        }
    }
    try {
        AuthenticatorData::parse($input);
    } catch (InvalidArgumentException) {
        // Truncated or malformed authenticator data.
    }
    foreach ([$input, urlencode($input), 'xn--' . bin2hex($input)] as $value) {
        Password::parsePhc(new Secret('$argon2id$' . $value));
        $key->verify(new Secret($header . '.' . Jwk::encode($value) . '.' . Jwk::encode($input)), $clock);
        BasicAuth::parse('Basic ' . base64_encode($value));
        Text::form('a=' . $value . '&a=0');
        RedirectUri::match(['https://*.example.com/auth'], "https://$value.example.com/auth", static fn() => false);
        ResourceIndicator::valid("https://[$value]/");
        NetworkAddress::normalize($value);
        try {
            $scope = new Scope($value);
            if (!$scope->equals(new Scope((string) $scope))) {
                throw new RuntimeException('Scope round trip failed');
            }
        } catch (InvalidArgumentException) {
            // Invalid scope syntax is a documented parser outcome.
        }
        ++$count;
    }
} while (hrtime(true) < $end);
echo "Checked $count inputs\n";

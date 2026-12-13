<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Udibo\OAuth2\Crypto\{Der,Jwk};
use Udibo\OAuth2\Identity\PasskeyAlgorithm;
use Udibo\OAuth2\Secret;

/** Offline test authenticator. Only credentials created by this instance can be used. */
final class TestPasskeyAuthenticator
{
    /** @var array<string,TestPasskeyCredential> */
    private array $entries = [];
    /** @var array<string,Secret|\OpenSSLAsymmetricKey> */
    private array $keys = [];
    /** @var list<PasskeyAlgorithm> */
    private readonly array $algorithms;
    private readonly \Random\Randomizer $random;

    /**
     * Configure the test browser and its authenticator capabilities.
     * @param list<PasskeyAlgorithm> $algorithms
     */
    public function __construct(
        private readonly string $origin,
        array $algorithms = [PasskeyAlgorithm::ES256],
        private readonly bool $userVerified = true,
        private readonly bool $synced = true,
        private readonly bool $countSignatures = false,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        $this->random = new \Random\Randomizer($engine);
        $copy = [];
        foreach ($algorithms as $algorithm) {
            self::check($algorithm);
            $copy[] = $algorithm;
        }
        $this->algorithms = $copy;
    }

    private static function check(PasskeyAlgorithm $algorithm): void
    {
        if ($algorithm === PasskeyAlgorithm::RS256) {
            throw new \InvalidArgumentException('RSA unavailable in the test authenticator');
        }
        if (!in_array($algorithm, [PasskeyAlgorithm::ES256, PasskeyAlgorithm::EdDSA], true)
            && (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000 || Der::mlDsaPrivate($algorithm->algorithm(), str_repeat("\0", 32)) === false)) {
            throw new \InvalidArgumentException('ML-DSA unavailable');
        }
    }

    /** Return public registrations in creation order.
     * @return list<TestPasskeyCredential>
     */
    public function credentials(): array
    {
        return array_values($this->entries);
    }

    /** Show only public registrations in debug output.
     * @return array{credentials:list<TestPasskeyCredential>}
     */
    public function __debugInfo(): array
    {
        return ['credentials' => $this->credentials()];
    }

    /** Keep ephemeral signing keys local to this instance. */
    public function __serialize(): never
    {
        throw new \LogicException('Test passkeys cannot be serialized');
    }

    /** @return array{Secret|\OpenSSLAsymmetricKey,string} */
    private function createKey(PasskeyAlgorithm $algorithm, ?int $coseAlgorithm): array
    {
        self::check($algorithm);
        $alg = $coseAlgorithm ?? $algorithm->value;
        if ($algorithm === PasskeyAlgorithm::EdDSA) {
            $pair = sodium_crypto_sign_seed_keypair($this->random->getBytes(32));
            return [new Secret(sodium_crypto_sign_secretkey($pair)), PasskeyEncoding::cose([1 => 1,3 => $alg,-1 => 6,-2 => sodium_crypto_sign_publickey($pair)])];
        }
        $ec = $algorithm === PasskeyAlgorithm::ES256;
        $key = $ec ? openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'])
            : Der::mlDsaPrivate($algorithm->algorithm(), $this->random->getBytes(32));
        if ($key === false || ($details = openssl_pkey_get_details($key)) === false) {
            throw new \RuntimeException('Cannot generate a test passkey');
        }
        if (!$ec) {
            return [$key, PasskeyEncoding::cose([1 => 7,3 => $alg,-1 => Der::mlDsaPublicBytes($algorithm->algorithm(), $details['key'])])];
        }
        $point = $details['ec'] ?? null;
        if (!is_array($point) || !is_string($point['x'] ?? null) || !is_string($point['y'] ?? null)) {
            throw new \RuntimeException('Missing P-256 point');
        }
        return [$key, PasskeyEncoding::cose([1 => 2,3 => $alg,-1 => 1,-2 => str_pad($point['x'], 32, "\0", STR_PAD_LEFT),-3 => str_pad($point['y'], 32, "\0", STR_PAD_LEFT)])];
    }

    /** @param list<array{alg:int}> $params */
    private function choose(array $params): PasskeyAlgorithm
    {
        foreach ($params as $param) {
            $candidate = PasskeyAlgorithm::tryFrom($param['alg']);
            if (in_array($candidate, $this->algorithms, true)) {
                return $candidate;
            }
        }
        throw new \InvalidArgumentException('No compatible test passkey algorithm');
    }

    /**
     * Create a local registration for the public options from startRegistration.
     * @param array{rp:array{id:string},user:array{id:string},challenge:string,pubKeyCredParams:list<array{alg:int}>} $options
     * @param array<array-key,mixed> $attestationStatement Map of integers, UTF-8 strings, TestPasskeyBytes and nested maps.
     */
    public function register(
        array $options,
        ?string $origin = null,
        ?PasskeyAlgorithm $algorithm = null,
        ?int $coseAlgorithm = null,
        string $attestationFormat = 'none',
        array $attestationStatement = [],
        ?string $topOrigin = null,
        ?bool $crossOrigin = null,
    ): \stdClass {
        $rp = $options['rp']['id'];
        if ($rp === '') {
            throw new \InvalidArgumentException('Missing test relying party');
        }
        $algorithm ??= $this->choose($options['pubKeyCredParams']);
        [$key,$cose] = $this->createKey($algorithm, $coseAlgorithm);
        $raw = $this->random->getBytes(16);
        $id = Jwk::encode($raw);
        $count = $this->countSignatures ? 1 : 0;
        $data = PasskeyEncoding::data($rp, $count, $this->userVerified, $this->synced, str_repeat("\0", 16) . pack('n', 16) . $raw . $cose);
        $client = PasskeyEncoding::clientData('webauthn.create', $options['challenge'], $origin ?? $this->origin, $topOrigin, $crossOrigin);
        $attestation = PasskeyEncoding::attestation($data, $attestationFormat, $attestationStatement);
        $this->entries[$id] = new TestPasskeyCredential($id, $rp, $options['user']['id'], $count, $algorithm);
        $this->keys[$id] = $key;
        return self::response($id, (object) ['clientDataJSON' => Jwk::encode($client),'attestationObject' => Jwk::encode($attestation),'transports' => ['internal','hybrid']]);
    }

    private static function response(string $id, \stdClass $response): \stdClass
    {
        return (object) ['id' => $id,'rawId' => $id,'type' => 'public-key','clientExtensionResults' => new \stdClass(),'authenticatorAttachment' => 'platform','response' => $response];
    }

    /**
     * Answer a test challenge for a previously registered relying party.
     * @param array{rpId:string,challenge:string,allowCredentials?:list<array{id:string}>} $options
     */
    public function authenticate(
        array $options,
        ?string $credentialId = null,
        ?string $origin = null,
        ?bool $userVerified = null,
        ?string $topOrigin = null,
        ?bool $crossOrigin = null,
        ?int $signCount = null,
        ?bool $synced = null,
    ): \stdClass {
        $allowed = $credentialId === null ? array_column($options['allowCredentials'] ?? [], 'id') : [$credentialId];
        foreach ($this->entries as $id => $credential) {
            if ($credential->rpId !== $options['rpId'] || ($allowed !== [] && !in_array($id, $allowed, true))) {
                continue;
            }
            $count = $credential->signCount + (int) $this->countSignatures;
            $data = PasskeyEncoding::data($credential->rpId, $signCount ?? $count, $userVerified ?? $this->userVerified, $synced ?? $this->synced);
            $client = PasskeyEncoding::clientData('webauthn.get', $options['challenge'], $origin ?? $this->origin, $topOrigin, $crossOrigin);
            $signed = $data . hash('sha256', $client, true);
            $key = $this->keys[$id];
            if ($key instanceof Secret) {
                $bytes = $key->expose();
                if (strlen($bytes) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                    throw new \LogicException("Invalid test signing key");
                }
                $signature = sodium_crypto_sign_detached($signed, $bytes);
            } elseif (!openssl_sign($signed, $signature, $key, $credential->algorithm === PasskeyAlgorithm::ES256 ? 'sha256' : 0) || !is_string($signature)) {
                throw new \RuntimeException('Test passkey signing failed');
            }
            $this->entries[$id] = new TestPasskeyCredential($id, $credential->rpId, $credential->userHandle, $count, $credential->algorithm);
            return self::response($id, (object) ['clientDataJSON' => Jwk::encode($client),'authenticatorData' => Jwk::encode($data),'signature' => Jwk::encode($signature),'userHandle' => $credential->userHandle]);
        }
        throw new \InvalidArgumentException('No matching test passkey');
    }
}

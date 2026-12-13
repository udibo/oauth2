<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\{Passkey,PasskeyUse,PasskeyChallenge,PasskeyChallengeStoreInterface,PasskeyStoreInterface,PasskeyAddResult,PasskeyCeremonyKind};

/**
 * Register, verify and manage discoverable credentials for an application.
 * @example examples/passkeys.php
 */
final readonly class PasskeyService
{
    /** Authentication method reference for proof of possession. */
    public const PASSKEY_AMR = 'pop';
    /** Algorithms offered to browsers by default. */
    public const DEFAULT_ALGORITHMS = [PasskeyAlgorithm::EdDSA,PasskeyAlgorithm::ES256,PasskeyAlgorithm::RS256];
    /** @var list<PasskeyAlgorithm> */
    private array $algorithms;
    /**
     * Use shared stores and a shared limiter when running across workers.
     * @param list<PasskeyAlgorithm> $algorithms
     * @param null|\Closure(IdentityEvent):void $onEvent
     */
    public function __construct(
        private PasskeyStoreInterface $store,
        private PasskeyChallengeStoreInterface $challenges,
        private ClockInterface $clock,
        /** Maximum number of credentials across all relying parties per account. */
        public int $maxPasskeysPerUser = 25,
        private int $challengeTtlMs = 300000,
        private PasskeyUserVerification $userVerification = PasskeyUserVerification::Preferred,
        array $algorithms = self::DEFAULT_ALGORITHMS,
        private ?RateLimiterInterface $rateLimiter = null,
        private ProtectionMode $protectionMode = ProtectionMode::Enforce,
        private ?\Closure $onEvent = null,
        private ?LoggerInterface $logger = null,
        private \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if ($maxPasskeysPerUser < 1 || $challengeTtlMs < 1 || $challengeTtlMs > 4294967295 || $algorithms === []) {
            throw new \InvalidArgumentException('Invalid passkey limits or algorithms');
        }
        $this->algorithms = self::configured($algorithms);
    }
    /** @param array<array-key,mixed> $algorithms
     * @return list<PasskeyAlgorithm>
     */
    private static function configured(array $algorithms): array
    {
        $result = [];
        foreach ($algorithms as $algorithm) {
            if (!$algorithm instanceof PasskeyAlgorithm || in_array($algorithm, $result, true)) {
                throw new \InvalidArgumentException('Expected unique passkey algorithms');
            }
            if (!in_array($algorithm, self::DEFAULT_ALGORITHMS, true) && (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000 || !self::supported($algorithm))) {
                throw new \InvalidArgumentException('ML-DSA unavailable');
            }
            $result[] = $algorithm;
        }
        return $result;
    }
    private static function supported(PasskeyAlgorithm $algorithm): bool
    {
        try {
            $der = \Udibo\OAuth2\Crypto\Der::mlDsa($algorithm->algorithm(), str_repeat("\0", 32), true);
            return openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n") !== false;
        } catch (\Throwable) {
            return false;
        }
    }
    /** @return array{id:string,type:string,transports:list<string>} */
    private static function descriptor(Passkey $key): array
    {
        return ['id' => $key->credentialId,'type' => 'public-key','transports' => $key->transports];
    }
    /** @return array{Secret,string} */
    private function start(PasskeyRelyingParty $rp, PasskeyCeremonyKind $kind, ?string $userId): array
    {
        $random = new \Random\Randomizer($this->engine);
        $id = new Secret(Jwk::encode($random->getBytes(32)));
        $challenge = Jwk::encode($random->getBytes(32));
        $this->challenges->put($id->expose(), new PasskeyChallenge($challenge, $kind, $rp->id, $this->clock->now()->modify('+' . $this->challengeTtlMs . ' milliseconds'), $userId));
        return [$id,$challenge];
    }
    private function admitStart(?string $rateLimitKey, ?string $userId): void
    {
        if ($rateLimitKey === null) {
            return;
        }
        if ($this->rateLimiter === null || $rateLimitKey === '') {
            throw new \InvalidArgumentException('A start key requires a limiter and a nonempty caller identifier');
        }
        $this->throttle($this->rateLimiter, 'passkey:start:' . $rateLimitKey, $userId, null);
    }

    /** Issue resident credential creation options for a signed-in account.
     * @param string|null $rateLimitKey Trusted caller key for the configured limiter's separate start window.
     * @return PasskeyCeremony<array{challenge:string,timeout:int,rp:array{id:string,name:string},user:array{id:string,name:string,displayName:string},pubKeyCredParams:list<array{alg:int,type:string}>,attestation:string,excludeCredentials:list<array{id:string,type:string,transports:list<string>}>,authenticatorSelection:array{residentKey:string,requireResidentKey:bool,userVerification:string},extensions:array{credProps:bool},hints:array{}}>
     */
    public function startRegistration(PasskeyRelyingParty $relyingParty, PasskeyUser $user, ?string $rateLimitKey = null): PasskeyCeremony
    {
        $this->admitStart($rateLimitKey, $user->id);
        $existing = $this->store->listPasskeys($user->id);
        if (count($existing) >= $this->maxPasskeysPerUser) {
            throw new IdentityError(IdentityErrorCode::PasskeyLimitReached);
        }
        $exclude = [];
        foreach ($existing as $key) {
            if ($key->rpId === $relyingParty->id) {
                $exclude[] = self::descriptor($key);
            }
        }
        [$id,$challenge] = $this->start($relyingParty, PasskeyCeremonyKind::Registration, $user->id);
        return new PasskeyCeremony($id, ['challenge' => $challenge,'timeout' => $this->challengeTtlMs,
            'rp' => ['name' => $relyingParty->name,'id' => $relyingParty->id],
            'user' => ['id' => Jwk::encode($user->id),'name' => $user->name,'displayName' => $user->displayName ?? $user->name],
            'pubKeyCredParams' => array_map(static fn(PasskeyAlgorithm $alg) => ['alg' => $alg->value,'type' => 'public-key'], $this->algorithms),
            'attestation' => 'none','excludeCredentials' => $exclude,
            'authenticatorSelection' => ['residentKey' => 'required','requireResidentKey' => true,'userVerification' => $this->userVerification->value],
            'extensions' => ['credProps' => true],'hints' => [],
        ]);
    }
    /** Omit the user ID for a discoverable sign-in.
     * @param string|null $rateLimitKey Trusted caller key for the configured limiter's separate start window.
     * @return PasskeyCeremony<array{rpId:string,userVerification:string,challenge:string,timeout:int,allowCredentials?:list<array{id:string,type:string,transports:list<string>}>}>
     */
    public function startAuthentication(PasskeyRelyingParty $relyingParty, ?string $userId = null, ?string $rateLimitKey = null): PasskeyCeremony
    {
        $this->admitStart($rateLimitKey, $userId);
        $options = ['rpId' => $relyingParty->id,'userVerification' => $this->userVerification->value];
        if ($userId !== null) {
            $keys = $this->store->listPasskeys($userId, $relyingParty->id);
            if ($keys === []) {
                throw new IdentityError(IdentityErrorCode::PasskeyNotRegistered);
            }
            $options['allowCredentials'] = array_map(self::descriptor(...), $keys);
        }
        [$id,$challenge] = $this->start($relyingParty, PasskeyCeremonyKind::Authentication, $userId);
        return new PasskeyCeremony($id, $options + ['challenge' => $challenge,'timeout' => $this->challengeTtlMs]);
    }
    private function take(#[\SensitiveParameter] Secret $id): ?PasskeyChallenge
    {
        $challenge = $this->challenges->take($id->expose());
        return $challenge !== null && $challenge->expiresAt > $this->clock->now() ? $challenge : null;
    }
    private static function label(?string $name): string
    {
        $value = mb_substr(Text::trim($name ?? ''), 0, 64, 'UTF-8');
        return $value === '' ? 'Passkey' : $value;
    }
    private function refused(string $userId, PasskeyRegistrationFailureReason $reason): PasskeyRegistrationFailureReason
    {
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyRegistrationFailed, $userId, reason: $reason));
        return $reason;
    }
    /** Consume the challenge and register the browser's JSON response as an unattested credential. */
    public function finishRegistration(PasskeyRelyingParty $relyingParty, #[\SensitiveParameter] Secret $ceremonyId, string $userId, #[\SensitiveParameter] \stdClass $response, ?string $name = null): PasskeyRegistered|PasskeyRegistrationFailureReason
    {
        $challenge = $this->take($ceremonyId);
        if ($challenge === null) {
            return $this->refused($userId, PasskeyRegistrationFailureReason::ExpiredChallenge);
        }
        if ($challenge->ceremony !== PasskeyCeremonyKind::Registration || $challenge->rpId !== $relyingParty->id || $challenge->userId !== $userId) {
            return $this->refused($userId, PasskeyRegistrationFailureReason::Invalid);
        }
        try {
            [$data,$transports] = (new WebAuthn($relyingParty, $challenge, $this->userVerification === PasskeyUserVerification::Required))->registration($response, $this->algorithms);
        } catch (\InvalidArgumentException|\JsonException) {
            return $this->refused($userId, PasskeyRegistrationFailureReason::Invalid);
        }
        $key = new Passkey(Jwk::encode($data->credentialId), $userId, $relyingParty->id, $data->publicKey, $data->counter, $transports, $data->aaguid, $data->has(8), $data->has(16), self::label($name), $this->clock->now());
        $added = $this->store->addPasskey($key, $this->maxPasskeysPerUser);
        if ($added !== PasskeyAddResult::Added) {
            return $this->refused($userId, $added === PasskeyAddResult::Duplicate ? PasskeyRegistrationFailureReason::Duplicate : PasskeyRegistrationFailureReason::LimitReached);
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyRegistered, $userId, credentialId: $key->credentialId, multiDevice: $key->multiDevice));
        return new PasskeyRegistered($key, $data->has(4));
    }
    private function rejected(PasskeyVerifyFailureReason $reason, ?string $credentialId, ?string $userId): PasskeyVerifyFailureReason
    {
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyVerifyFailed, $userId, reason: $reason, credentialId: $credentialId));
        return $reason;
    }
    private static function credentialId(mixed $id): ?string
    {
        if (!is_string($id) || strlen($id) > 1364) {
            return null;
        }
        try {
            return Jwk::encode(Jwk::decode($id)) === $id ? $id : null;
        } catch (\InvalidArgumentException) {
            return null;
        }
    }
    private function throttle(RateLimiterInterface $limiter, string $key, ?string $user, ?string $credential): void
    {
        $enforce = $this->protectionMode === ProtectionMode::Enforce;
        try {
            $decision = $limiter->check($key);
        } catch (\Throwable $error) {
            $delay = $error instanceof IdentityError ? $error->retryAfterMs ?? 1000 : 1000;
            $this->emit(new IdentityEvent(IdentityEventType::PasskeyVerifyRateLimited, $user, enforced: $enforce, retryAfterMs: $delay, credentialId: $credential));
            if ($enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: $delay, previous: $error);
            }
            $this->log('Passkey limiter unavailable');
            return;
        }
        if (!$decision->allowed) {
            $delay = max(1, $decision->retryAfterMs);
            $this->emit(new IdentityEvent(IdentityEventType::PasskeyVerifyRateLimited, $user, enforced: $enforce, retryAfterMs: $delay, credentialId: $credential));
            if ($enforce) {
                throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: $delay);
            }
        }
    }
    /** Verify a browser assertion and atomically record its use. Only PasskeyVerified indicates success. */
    public function finishAuthentication(PasskeyRelyingParty $relyingParty, #[\SensitiveParameter] Secret $ceremonyId, #[\SensitiveParameter] \stdClass $response, ?string $userId = null, ?string $rateLimitKey = null): PasskeyVerified|PasskeyVerifyFailureReason
    {
        $challenge = $this->take($ceremonyId);
        $id = self::credentialId($response->id ?? null);
        $bound = $challenge?->userId;
        $user = $userId ?? $bound;
        $budget = $user !== null ? 'passkey:verify:' . $user : ($rateLimitKey !== null ? 'passkey:verify:anonymous:' . $rateLimitKey : null);
        if ($budget !== null && $this->rateLimiter !== null) {
            $this->throttle($this->rateLimiter, $budget, $user, $id);
        }
        if ($challenge === null) {
            return $this->rejected(PasskeyVerifyFailureReason::ExpiredChallenge, $id, $userId);
        }
        if ($challenge->ceremony !== PasskeyCeremonyKind::Authentication || $challenge->rpId !== $relyingParty->id || ($userId !== null && $bound !== $userId)) {
            return $this->rejected(PasskeyVerifyFailureReason::Invalid, $id, $user);
        }
        $key = $id === null ? null : $this->store->findPasskey($id);
        if ($key === null || $key->rpId !== $relyingParty->id || $key->credentialId !== $id) {
            return $this->rejected(PasskeyVerifyFailureReason::UnknownPasskey, $id, $bound);
        }
        if ($bound !== null && $key->userId !== $bound) {
            return $this->rejected(PasskeyVerifyFailureReason::Invalid, $id, $bound);
        }
        try {
            $data = (new WebAuthn($relyingParty, $challenge, $this->userVerification === PasskeyUserVerification::Required))->assertion($response, $key);
        } catch (\InvalidArgumentException|\JsonException) {
            return $this->rejected(PasskeyVerifyFailureReason::Invalid, $id, $key->userId);
        }
        if (($data->counter > 0 || $key->signCount > 0) && $data->counter <= $key->signCount) {
            return $this->rejected(PasskeyVerifyFailureReason::SignCount, $id, $key->userId);
        }
        $now = $this->clock->now();
        if (!$this->store->recordUse($key->credentialId, new PasskeyUse($key->signCount, $data->counter, $data->has(16), $now))) {
            return $this->rejected(PasskeyVerifyFailureReason::Replayed, $id, $key->userId);
        }
        if ($budget !== null && $this->rateLimiter !== null) {
            try {
                $this->rateLimiter->reset($budget);
            } catch (\Throwable) {
                $this->log('Passkey budget reset failed');
            }
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyVerifySucceeded, $key->userId, credentialId: $id, userVerified: $data->has(4)));
        return new PasskeyVerified($key->userId, new Passkey($key->credentialId, $key->userId, $key->rpId, $key->publicKey, $data->counter, $key->transports, $key->aaguid, $key->multiDevice, $data->has(16), $key->name, $key->createdAt, $now), $data->has(4));
    }
    /** List the account's credentials, optionally scoped to one relying party.
     * @return list<Passkey>
     */
    public function listPasskeys(string $userId, ?string $rpId = null): array
    {
        return $this->store->listPasskeys($userId, $rpId);
    }
    /** Rename an owned credential, trimming the label to 64 code points. */
    public function renamePasskey(string $userId, string $credentialId, string $name): bool
    {
        if (!$this->store->renamePasskey($userId, $credentialId, self::label($name))) {
            return false;
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyRenamed, $userId, credentialId: $credentialId));
        return true;
    }
    /** Remove an owned credential. */
    public function removePasskey(string $userId, string $credentialId): bool
    {
        if (!$this->store->removePasskey($userId, $credentialId)) {
            return false;
        }
        $this->emit(new IdentityEvent(IdentityEventType::PasskeyRemoved, $userId, credentialId: $credentialId));
        return true;
    }
    private function emit(IdentityEvent $event): void
    {
        if ($this->onEvent !== null) {
            try {
                ($this->onEvent)($event);
            } catch (\Throwable) {
                $this->log('Passkey event callback failed');
            }
        }
    }
    private function log(string $message): void
    {
        try {
            $this->logger?->error($message);
        } catch (\Throwable) {
            // A failed diagnostic cannot change the verification result.
        }
    }
}

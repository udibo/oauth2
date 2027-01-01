<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{DefaultAccountLockout, LockoutFailureResult, LockoutStatus};
use Udibo\OAuth2\Store\{Database, LockoutRecord, LockoutStoreInterface, MemoryLockoutStore};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Identity\{IdentityService, ProtectionMode, IdentityError, IdentityErrorCode, IdentityUser, PasswordCredential, PasswordHashParams, PasswordNotCheckedException, IdentityEvent, Pbkdf2PasswordHasher, DefaultRateLimiter};
use Udibo\OAuth2\Store\{MemoryIdentityUserStore, MemoryIdentitySessionService, MemoryRateLimitStore, RateLimitStoreInterface, RateLimitWindow};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Identity\{TokenFlowService,DeliveryMessage,AccountUnlocked,UnlockRefusal,EmailVerified,LinkRefusal,IdentityUserInterface};
use Udibo\OAuth2\Store\{TokenFlowStoreInterface,TokenFlowRecord,MemoryTokenFlowStore,IdentityUserStoreInterface};
use Udibo\OAuth2\Identity\{Pbkdf2Verifier,IdentityOtpOptions,CodeDeliveryMessage,SignInLinkConsumed,SignInLinkRefusal,TokenPurpose};
use Udibo\OAuth2\Store\{MemoryOtpStore,OtpStoreInterface,OtpRecord};
use Udibo\OAuth2\Identity\{MfaService,MfaMethod,MfaTotpOptions,MfaVerified};
use Udibo\OAuth2\Store\{MfaStoreInterface,MfaTotpRecord,MemoryMfaStore};
use Udibo\OAuth2\Identity\{PasskeyService,PasskeyRelyingParty,PasskeyAlgorithm,PasskeyUserVerification,PasskeyUser,PasskeyVerified,PasskeyRegistered};
use Udibo\OAuth2\Store\{Passkey,PasskeyChallenge,PasskeyUse,MemoryPasskeyStore,MemoryPasskeyChallengeStore,PasskeyStoreInterface,PasskeyChallengeStoreInterface,PasskeyAddResult,PasskeyCeremonyKind};

require_once __DIR__ . '/ExternalFixture.php';
/** Writes every library log entry to PHP's error log, where the runner reads the harness's log. */
final class ErrorLog extends Psr\Log\AbstractLogger
{
    public function log($level, string|Stringable $message, array $context = []): void
    {
        error_log("$level: $message " . print_r($context, true));
    }
}
final class ScenarioPasskeys implements PasskeyStoreInterface, PasskeyChallengeStoreInterface
{
    private MemoryPasskeyStore $store;
    private MemoryPasskeyChallengeStore $challenges;
    public function __construct(private IdentityHarness $h, ManualClock $clock)
    {
        $this->store = new MemoryPasskeyStore();
        $this->challenges = new MemoryPasskeyChallengeStore($clock);
    }
    public function listPasskeys(string $userId, ?string $rpId = null): array
    {
        $this->h->hit('passkey_store.list');
        return $this->store->listPasskeys($userId, $rpId);
    }
    public function findPasskey(string $credentialId): ?Passkey
    {
        $this->h->hit('passkey_store.find');
        return $this->store->findPasskey($credentialId);
    }
    public function addPasskey(Passkey $passkey, int $limit): PasskeyAddResult
    {
        $this->h->hit('passkey_store.add');
        return $this->store->addPasskey($passkey, $limit);
    }
    public function recordUse(string $credentialId, PasskeyUse $use): bool
    {
        $this->h->hit('passkey_store.record_use');
        return $this->store->recordUse($credentialId, $use);
    }
    public function renamePasskey(string $userId, string $credentialId, string $name): bool
    {
        $this->h->hit('passkey_store.rename');
        return $this->store->renamePasskey($userId, $credentialId, $name);
    }
    public function removePasskey(string $userId, string $credentialId): bool
    {
        $this->h->hit('passkey_store.remove');
        return $this->store->removePasskey($userId, $credentialId);
    }
    public function put(#[\SensitiveParameter] string $ceremonyId, PasskeyChallenge $challenge): void
    {
        $this->h->hit('challenge_store.put');
        $this->challenges->put($ceremonyId, $challenge);
    }
    public function take(#[\SensitiveParameter] string $ceremonyId): ?PasskeyChallenge
    {
        $this->h->hit('challenge_store.take');
        return $this->challenges->take($ceremonyId);
    }
}
final class ScenarioMfa implements MfaStoreInterface
{
    private MemoryMfaStore $store;
    private array $ids = [];
    private array $confirming = [];
    public function __construct(private IdentityHarness $h)
    {
        $this->store = new MemoryMfaStore();
    }
    public function getTotp(string $userId): ?MfaTotpRecord
    {
        $this->h->hit('mfa_store.get');
        return $this->store->getTotp($userId);
    }
    public function setPendingTotp(string $userId, #[SensitiveParameter] Secret $secretBase32): void
    {
        $this->store->setPendingTotp($userId, $secretBase32);
        $this->ids[$userId] = $userId;
    }
    public function activateTotp(string $userId, #[SensitiveParameter] Secret $secretBase32, int $lastStep): bool
    {
        $this->h->hit('mfa_store.confirm');
        return $this->confirming[$userId] = $this->store->activateTotp($userId, $secretBase32, $lastStep);
    }
    public function clearTotp(string $userId): void
    {
        $this->store->clearTotp($userId);
    }
    public function advanceLastStep(string $userId, int $step): bool
    {
        $this->h->hit('mfa_store.advance');
        return $this->store->advanceLastStep($userId, $step);
    }
    public function getRecoveryHashes(string $userId): array
    {
        return $this->store->getRecoveryHashes($userId);
    }
    public function setRecoveryHashes(string $userId, #[SensitiveParameter] array $hashes): void
    {
        $confirming = $this->confirming[$userId] ?? false;
        unset($this->confirming[$userId]);
        if ($hashes === []) {
            $this->h->hit('mfa_store.disable');
        } elseif (!$confirming) {
            $this->h->hit('mfa_store.rotate_recovery');
        }
        $this->store->setRecoveryHashes($userId, $hashes);
    }
    public function consumeRecoveryHash(string $userId, #[SensitiveParameter] string $hash): bool
    {
        $this->h->hit('mfa_store.spend_recovery');
        return $this->store->consumeRecoveryHash($userId, $hash);
    }
    public function __serialize(): array
    {
        $rows = [];
        foreach ($this->ids as $id) {
            $r = $this->store->getTotp($id);
            $rows[] = [$id,$r?->secretBase32?->expose(),$r?->lastStep,$r?->pendingSecretBase32?->expose(),$this->store->getRecoveryHashes($id)];
        }
        return [$this->h,$rows,$this->confirming];
    }
    public function __unserialize(array $data): void
    {
        [$this->h,$rows,$this->confirming] = $data;
        $this->store = new MemoryMfaStore();
        foreach ($rows as [$id,$key,$step,$pending,$hashes]) {
            $this->ids[$id] = $id;
            if ($key !== null) {
                $this->store->setPendingTotp($id, new Secret($key));
                $this->store->activateTotp($id, new Secret($key), $step);
            }
            if ($pending !== null) {
                $this->store->setPendingTotp($id, new Secret($pending));
            }
            $this->store->setRecoveryHashes($id, $hashes);
        }
    }
}

final class ScenarioCodes implements OtpStoreInterface
{
    private MemoryOtpStore $store;
    private array $keys = [];
    public function __construct(private IdentityHarness $h)
    {
        $this->store = new MemoryOtpStore();
    }
    public function create(#[SensitiveParameter] OtpRecord $record): void
    {
        $this->h->hit('otp_store.create');
        $this->store->create($record);
        $this->keys[$record->email] = [$record->email,$record->purpose];
    }
    public function findActive(string $email, string $purpose): ?OtpRecord
    {
        $this->h->hit('otp_store.find_active');
        return $this->store->findActive($email, $purpose);
    }
    public function recordAttempt(string $id): int
    {
        $this->h->hit('otp_store.record_attempt');
        return $this->store->recordAttempt($id);
    }
    public function consume(string $id): bool
    {
        $this->h->hit('otp_store.consume');
        return $this->store->consume($id);
    }
    public function invalidateById(string $id): void
    {
        $this->h->hit('otp_store.invalidate_by_id');
        $this->store->invalidateById($id);
    }
    public function invalidate(string $email, string $purpose): void
    {
        $this->h->hit('otp_store.invalidate');
        $this->store->invalidate($email, $purpose);
    }
    public function __serialize(): array
    {
        $rows = [];
        foreach ($this->keys as $key) {
            $r = $this->store->findActive(...$key);
            if ($r !== null) {
                $rows[] = [$r->id,$r->email,$r->purpose,$r->codeHash->expose(),$r->expiresAt,$r->attempts,$r->maxAttempts,$r->createdAt,$r->subject];
            }
        }
        return [$this->h,$rows];
    }
    public function __unserialize(array $data): void
    {
        [$this->h,$rows] = $data;
        $this->store = new MemoryOtpStore();
        foreach ($rows as $row) {
            $this->keys[$row[1]] = [$row[1],$row[2]];
            $row[3] = new Secret($row[3]);
            $this->store->create(new OtpRecord(...$row));
        }
    }
}

/** Intercept the two final lookup methods without changing the reference store. */
final readonly class ScenarioAccounts implements IdentityUserStoreInterface
{
    public function __construct(private IdentityHarness $h, private ScenarioUsers $users) {}
    public function create(array $profile, #[SensitiveParameter] PasswordCredential $credential): IdentityUser
    {
        return $this->users->create($profile, $credential);
    }
    public function findByIdentifier(string $identifier): ?IdentityUser
    {
        return $this->users->findByIdentifier($identifier);
    }
    public function findByEmail(string $email): ?IdentityUser
    {
        $this->h->hit('users.find_by_email');
        return $this->users->findByEmail($email);
    }
    public function emailOf(IdentityUserInterface $user): ?string
    {
        $this->h->hit('users.email_of');
        return $this->users->emailOf($user);
    }
    public function getCredential(string $userId): ?PasswordCredential
    {
        return $this->users->getCredential($userId);
    }
    public function setCredential(string $userId, #[SensitiveParameter] PasswordCredential $credential): void
    {
        $this->users->setCredential($userId, $credential);
    }
    public function resetCredential(string $userId, #[SensitiveParameter] PasswordCredential $credential): int
    {
        $this->h->hit('users.reset_credential');
        return $this->users->resetCredential($userId, $credential);
    }
    public function replaceCredential(string $userId, #[SensitiveParameter] ?PasswordCredential $expected, #[SensitiveParameter] PasswordCredential $credential, #[SensitiveParameter] ?Secret $legacyCredential = null): bool
    {
        $this->h->hit('users.replace_credential');
        return $this->users->replaceCredential($userId, $expected, $credential, $legacyCredential);
    }
    public function markEmailVerified(string $userId, ?string $email = null): void
    {
        $this->h->hit('users.mark_email_verified');
        $this->users->markEmailVerified($userId, $email);
    }
    public function getLegacyCredential(string $userId): ?Secret
    {
        $this->h->hit('users.get_legacy_credential');
        return $this->users->getLegacyCredential($userId);
    }
    public function clearLegacyCredential(string $userId): void
    {
        $this->h->hit('users.clear_legacy_credential');
        $this->users->clearLegacyCredential($userId);
    }
}

/** Persist only the fixture rows. Production Secret objects cannot be serialized. */
final class ScenarioLinks implements TokenFlowStoreInterface
{
    private array $ids = [];
    private MemoryTokenFlowStore $store;
    public function __construct(private IdentityHarness $h)
    {
        $this->store = new MemoryTokenFlowStore();
    }
    public function save(#[SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->h->hit('token_store.save');
        $this->store->save($record);
        $this->ids[] = $record->tokenHash;
    }
    public function get(string $tokenHash): ?TokenFlowRecord
    {
        $this->h->hit('token_store.get');
        return $this->store->get($tokenHash);
    }
    public function markConsumed(string $tokenHash, DateTimeImmutable $consumedAt): bool
    {
        $this->h->hit('token_store.mark_consumed');
        return $this->store->markConsumed($tokenHash, $consumedAt);
    }
    public function deleteBySubject(string $purpose, string $subject): void
    {
        $this->h->hit('token_store.delete_by_subject');
        $this->store->deleteBySubject($purpose, $subject);
    }
    public function replacePending(#[SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->h->hit('token_store.replace_pending');
        $this->store->replacePending($record);
        $this->ids[] = $record->tokenHash;
    }
    public function __serialize(): array
    {
        $rows = [];
        foreach ($this->ids as $hash) {
            $r = $this->store->get($hash);
            if ($r !== null) {
                $rows[] = [$hash,$r->purpose,$r->subject,$r->expiresAt,$r->createdAt,$r->data(),$r->consumedAt];
            }
        }
        return [$this->h,$rows];
    }
    public function __unserialize(array $data): void
    {
        [$this->h,$rows] = $data;
        $this->store = new MemoryTokenFlowStore();
        foreach ($rows as $row) {
            $this->ids[] = $row[0];
            $this->store->save(new TokenFlowRecord(...$row));
        }
    }
}

/** Deterministic fixture IDs for resolver-created accounts and storage faults. */
final class ScenarioUsers extends MemoryIdentityUserStore
{
    private array $ids = [];
    public function __construct(private IdentityHarness $harness)
    {
        parent::__construct(new MemoryIdentitySessionService($harness->clock));
    }
    public function seed(string $login, string $email, #[SensitiveParameter] ?PasswordCredential $credential): IdentityUser
    {
        $user = $this->newAccount(['login' => $login,'email' => $email]);
        parent::insert($user, $credential, null);
        $this->ids[] = $user->id();
        return $user;
    }
    protected function newAccount(array $profile): IdentityUser
    {
        $login = $profile['login'];
        $email = $profile['email'];
        return new IdentityUser('user-' . (count($this->ids) + 1), $login === '' ? null : $login, $email === '' ? null : $email);
    }
    protected function insert(IdentityUser $user, #[SensitiveParameter] ?PasswordCredential $credential, #[SensitiveParameter] ?Secret $legacy): void
    {
        if ($legacy === null) {
            $this->harness->hit('users.create');
        }
        parent::insert($user, $credential, $legacy);
        $this->ids[] = $user->id();
    }
    public function findByIdentifier(string $identifier): ?IdentityUser
    {
        $this->harness->hit('users.find_by_identifier');
        return parent::findByIdentifier($identifier);
    }
    public function getCredential(string $userId): ?PasswordCredential
    {
        $this->harness->hit('users.get_credential');
        return parent::getCredential($userId);
    }
    public function info(string $id): array
    {
        $credential = parent::getCredential($id);
        return ['has_credential' => $credential !== null,'credential_params' => $credential?->params === null ? null : array_filter((array) $credential->params, static fn(mixed $value): bool => $value !== null),'legacy' => parent::getLegacyCredential($id) !== null,'verified' => $this->account($id)?->emailVerified];
    }
    public function __serialize(): array
    {
        $rows = [];
        foreach ($this->ids as $id) {
            $credential = parent::getCredential($id);
            $rows[] = [$this->account($id),$credential?->hash->expose(),$credential?->salt,$credential?->params,parent::getLegacyCredential($id)?->expose()];
        }
        return [$this->harness,$rows,$this->harness->clock];
    }
    public function __unserialize(array $data): void
    {
        [$this->harness,$rows,$clock] = $data;
        parent::__construct(new MemoryIdentitySessionService($clock));
        foreach ($rows as [$user,$hash,$salt,$params,$legacy]) {
            parent::insert($user, $hash === null ? null : new PasswordCredential(new Secret($hash), $salt, $params), $legacy === null ? null : new Secret($legacy));
            $this->ids[] = $user->id();
        }
    }
}
final readonly class ScenarioRates implements RateLimitStoreInterface
{
    public function __construct(private IdentityHarness $harness, private MemoryRateLimitStore $store) {}
    public function increment(string $key, int $windowMs, int $nowMs): RateLimitWindow
    {
        $this->harness->hit('rate_store.increment');
        return $this->store->increment($key, $windowMs, $nowMs);
    }
    public function reset(string $key): void
    {
        $this->harness->hit('rate_store.reset');
        $this->store->reset($key);
    }
}

/** Test-only fault adapter and dispatcher for conformance/identity-ops.yaml. */
final class IdentityHarness implements LockoutStoreInterface
{
    public ManualClock $clock;
    private ScenarioUsers $users;
    private ScenarioLinks $links;
    private ScenarioCodes $codes;
    private array $outbox = [];
    private MemoryRateLimitStore $rates;
    private stdClass $config;
    private array $events = [];
    private int $waited = 0;

    private function limiter(stdClass $options): DefaultRateLimiter
    {
        $args = [];
        if (isset($options->limit)) {
            $args['limit'] = $options->limit;
        }
        if (isset($options->window_ms)) {
            $args['windowMs'] = $options->window_ms === 'unbounded' ? PHP_INT_MAX : $options->window_ms;
        }
        return new DefaultRateLimiter(new ScenarioRates($this, $this->rates), fn(): int => Database::ms($this->clock->now()), ...$args);
    }
    private function event(IdentityEvent $event): void
    {
        $this->events[] = array_filter(['credential_id' => $event->credentialId,'user_verified' => $event->userVerified,'multi_device' => $event->multiDevice,'method' => $event->method,'remaining_recovery_codes' => $event->remainingRecoveryCodes,'verifier_id' => $event->verifierId,'email' => $event->email,'sessions_revoked' => $event->sessionsRevoked,'hook' => $event->hook,'invalidated' => $event->invalidated,'flow' => $event->flow,'error' => $event->error,'type' => $event->type,'user_id' => $event->userId,'identifier' => $event->identifier,'reason' => $event->reason,'enforced' => $event->enforced,'retry_after_ms' => $event->retryAfterMs,'failures' => $event->lockout?->failures,'locked_until_ms' => $event->lockout?->lockedUntil === null ? null : Database::ms($event->lockout->lockedUntil)], static fn($v) => $v !== null);
    }

    private ?ExternalFixture $external = null;
    private ScenarioPasskeys $keys;
    private static function keyJson(Passkey $k): array
    {
        return ['credential_id' => $k->credentialId,'user_id' => $k->userId,'rp_id' => $k->rpId,'sign_count' => $k->signCount,'transports' => $k->transports,'aaguid' => $k->aaguid,'multi_device' => $k->multiDevice,'backed_up' => $k->backedUp,'name' => $k->name,'created_at_ms' => Database::ms($k->createdAt),'last_used_at_ms' => $k->lastUsedAt === null ? null : Database::ms($k->lastUsedAt)];
    }
    private function passkeys(string $op, stdClass $args): array
    {
        $c = $this->config->passkeys;
        $rp = new PasskeyRelyingParty($c->rp_id, $c->rp_name, $c->origins, $c->top_origins ?? [], $c->related_origins ?? []);
        $known = [];
        foreach (PasskeyAlgorithm::cases() as $alg) {
            $known[$alg->algorithm()] = $alg;
        }
        $service = new PasskeyService($this->keys, $this->keys, $this->clock, $c->max_passkeys_per_user ?? 25, $c->challenge_ttl_ms ?? 300000, PasskeyUserVerification::from($c->user_verification ?? 'preferred'), isset($c->algorithms) ? array_map(fn($name) => $known[$name], $c->algorithms) : PasskeyService::DEFAULT_ALGORITHMS, isset($c->rate_limit) ? $this->limiter($c->rate_limit) : null, ($c->log_only ?? false) ? ProtectionMode::LogOnly : ProtectionMode::Enforce, $this->event(...), logger: new ErrorLog());
        $user = $args->user_id ?? null;
        switch ($op) {
            case 'passkeys.start_registration':
            case 'passkeys.start_authentication':
                $result = $op === 'passkeys.start_registration' ? $service->startRegistration($rp, new PasskeyUser($user, $args->name, $args->display_name ?? null)) : $service->startAuthentication($rp, $user);
                return ['ceremony_id' => $result->ceremonyId->expose(),'options' => $result->options];
            case 'passkeys.finish_registration':
            case 'passkeys.finish_authentication':
                $id = new Secret($args->ceremony_id);
                $result = $op === 'passkeys.finish_registration' ? $service->finishRegistration($rp, $id, $user, $args->response, $args->name ?? null) : $service->finishAuthentication($rp, $id, $args->response, $user);
                if ($result instanceof BackedEnum) {
                    return ['status' => 'refused','reason' => $result];
                }
                return ['passkey' => self::keyJson($result->passkey),'user_verified' => $result->userVerified] + ($result instanceof PasskeyVerified ? ['status' => 'verified','user_id' => $result->userId] : ['status' => 'registered']);
            case 'passkeys.list':return ['passkeys' => array_map(self::keyJson(...), $service->listPasskeys($user, $rp->id))];
            case 'passkeys.rename':return ['renamed' => $service->renamePasskey($user, $args->credential_id, $args->name)];
            case 'passkeys.remove':return ['removed' => $service->removePasskey($user, $args->credential_id)];
        }
    }
    private ScenarioMfa $factors;
    private function mfa(string $op, stdClass $args): array|stdClass
    {
        $config = $this->config->mfa;
        $totp = (array) ($config->totp ?? []);
        if (isset($totp['period_ms'])) {
            $totp['periodSeconds'] = intdiv($totp['period_ms'], 1000);
            unset($totp['period_ms']);
        }
        $mfa = new MfaService($this->factors, $this->clock, totp: new MfaTotpOptions(...$totp), rateLimiter: $this->limiter($config->rate_limit ?? new stdClass()), protectionMode: ($config->log_only ?? false) ? ProtectionMode::LogOnly : ProtectionMode::Enforce, onEvent: $this->event(...), logger: new ErrorLog());
        $id = $args->user;
        $expose = static fn(#[SensitiveParameter] Secret $code) => $code->expose();
        switch ($op) {
            case 'mfa_store.activate':
                $key = new Secret($args->secret);
                $this->factors->setPendingTotp($id, $key);
                return ['activated' => $this->factors->activateTotp($id, $key, $args->step)];
            case 'mfa.status':return ['status' => $mfa->enrollmentStatus($id)];
            case 'mfa.start_enrollment':
                $start = $mfa->startEnrollment($id, $args->issuer, $args->account_name);
                return ['secret' => $start->base32->expose(),'provisioning_uri' => $start->otpauthUri->expose()];
            case 'mfa.confirm_enrollment':
                $confirmation = $mfa->confirmEnrollment($id, new Secret($args->code));
                return ['confirmed' => $confirmation !== null,'recovery_codes' => array_map($expose, $confirmation->recoveryCodes ?? [])];
            case 'mfa.verify':
                $result = $mfa->verify($id, new Secret($args->code), isset($args->method) ? MfaMethod::from($args->method) : null);
                return $result instanceof MfaVerified ? ['valid' => true,'reason' => null,'method' => $result->method,'remaining_recovery_codes' => $result->remainingRecoveryCodes] : ['valid' => false,'reason' => $result,'method' => null,'remaining_recovery_codes' => null];
            case 'mfa.disable':
                $mfa->disable($id);
                return new stdClass();
            case 'mfa.regenerate_recovery_codes':
                return ['recovery_codes' => array_map($expose, $mfa->regenerateRecoveryCodes($id))];
            default:throw new BadMethodCallException();
        }
    }

    private function service(): IdentityService
    {
        $config = $this->config;
        $hasher = new Pbkdf2PasswordHasher(...(array) ($config->password ?? []));
        $args = [];
        if (isset($config->failed_sign_in_floor_ms)) {
            $args['failedSignInFloorMs'] = $config->failed_sign_in_floor_ms;
        }
        $limit = $config->rate_limits->sign_in ?? $config->rate_limits->default ?? null;
        $resolver = $config->resolver ?? null;
        if (isset($config->legacy)) {
            $args['legacyVerifiers'] = [new Pbkdf2Verifier(...(array) $config->legacy)];
        }
        if (isset($config->mail)) {
            $args['tokens'] = new TokenFlowService($this->links, $this->clock);
            $args['mailLimiter'] = $this->limiter($config->rate_limits->default ?? new stdClass());
            if (isset($config->mail->codes)) {
                $options = [];
                foreach (['digits' => 'digits','ttl_ms' => 'ttlMs','max_attempts' => 'maxAttempts'] as $key => $target) {
                    if (isset($config->mail->codes->$key)) {
                        $options[$target] = $config->mail->codes->$key;
                    }
                }
                $args['otp'] = new IdentityOtpOptions($this->codes, $this->clock, ...$options);
                $args['codeDelivery'] = function (#[SensitiveParameter] CodeDeliveryMessage $message) {
                    $this->hit('delivery.send');
                    $this->outbox[] = ['kind' => 'sign_in_code','to' => $message->to,'code' => $message->code->expose(),'user_id' => $message->subject,'expires_at_ms' => Database::ms($message->expiresAt)];
                };
            }
            $args['delivery'] = function (#[SensitiveParameter] DeliveryMessage $message) {
                $this->hit('delivery.send');
                $this->outbox[] = ($message->purpose === TokenPurpose::SignIn ? ['kind' => 'sign_in_link','binding' => $message->binding] : []) + ['kind' => str_replace('-', '_', $message->purpose->value),'to' => $message->to,'token' => $message->token->expose(),'user_id' => $message->subject,'expires_at_ms' => Database::ms($message->expiresAt)];
            };
        }
        return new IdentityService(
            new ScenarioAccounts($this, $this->users),
            $hasher,
            $limit !== null ? $this->limiter($limit) : null,
            isset($config->lockout) ? $this->lockout : null,
            ($config->log_only ?? false) ? ProtectionMode::LogOnly : ProtectionMode::Enforce,
            ...$args,
            onEvent: $this->event(...),
            logger: new ErrorLog(),
            resolveUnknownIdentifier: $resolver === null ? null : function (string $key, #[SensitiveParameter] Secret $password) use ($hasher, $resolver) {
                return match ($resolver->returns) {
                    'create' => $password->matches($resolver->password) ? $this->users->create(['login' => $key,'email' => str_contains($key, '@') ? $key : null], $hasher->hash($password)) : null,
                    'existing' => $this->users->findByIdentifier($resolver->login),
                    'fail' => throw new RuntimeException(),
                    'not_checked' => throw new PasswordNotCheckedException(),
                    'none' => null,
                };
            },
            sleep: function (int $ms) {
                $this->waited += $ms;
            },
        );
    }

    private MemoryLockoutStore $store;
    private DefaultAccountLockout $lockout;
    private array $faults = [];
    private array $fired = [];
    private array $visits = [];
    private array $before = [];

    public function __construct()
    {
        $this->clock = new ManualClock(Database::instant(1000000000000));
    }

    private static function options(stdClass $input, array $names): void
    {
        if (array_diff(array_keys((array) $input), $names) !== []) {
            throw new InvalidArgumentException('Unsupported identity option');
        }
    }

    private function configure(stdClass $input): void
    {
        self::options($input, ['external','passkeys','mfa','legacy','mail','password','lockout','faults','resolver','log_only','failed_sign_in_floor_ms','rate_limits','rate_limit']);
        self::options($input->rate_limits ?? new stdClass(), ['default','sign_in']);
        foreach ([$input->rate_limits->default ?? new stdClass(),$input->rate_limit ?? new stdClass(),$input->rate_limits->sign_in ?? new stdClass()] as $limit) {
            self::options($limit, ['limit','window_ms']);
        }
        self::options($input->mfa ?? new stdClass(), ['totp','rate_limit','log_only']);
        self::options($input->mfa->rate_limit ?? new stdClass(), ['limit','window_ms']);
        self::options($input->mfa->totp ?? new stdClass(), ['algorithm','digits','period_ms','windows']);
        if (isset($input->mfa->totp->period_ms) && $input->mfa->totp->period_ms % 1000 !== 0) {
            throw new InvalidArgumentException();
        }
        self::options($input->passkeys ?? new stdClass(), ['rp_id','rp_name','origins','top_origins','related_origins','user_verification','max_passkeys_per_user','challenge_ttl_ms','algorithms','rate_limit','log_only']);
        self::options($input->passkeys->rate_limit ?? new stdClass(), ['limit','window_ms']);
        $this->keys = new ScenarioPasskeys($this, $this->clock);
        $this->factors = new ScenarioMfa($this);
        self::options($input->legacy ?? new stdClass(), ['id']);
        self::options($input->mail ?? new stdClass(), ['codes']);
        self::options($input->mail->codes ?? new stdClass(), ['max_attempts','ttl_ms','digits']);
        $this->codes = new ScenarioCodes($this);
        $this->links = new ScenarioLinks($this);
        $this->external = null;
        if (isset($input->external)) {
            self::options($input->external, ['provider','audience','team_id','key_id','private_key','issuer','client_id','client_secret','token_endpoint_auth_method','scopes','max_transient_age_ms','upstream','authorization_endpoint','token_endpoint','userinfo_endpoint','azp','require_iss','uses_pkce','scope_separator','authorization_params']);
            if (!in_array($input->external->provider, ['oauth2','github','discord','oidc','google','apple','microsoft'], true)) {
                throw new InvalidArgumentException('Unsupported provider');
            }
            $this->external = new ExternalFixture($input->external, $this->clock);
        }
        $this->config = $input;
        $this->users = new ScenarioUsers($this);
        $this->rates = new MemoryRateLimitStore();
        self::options($input->resolver ?? new stdClass(), ['returns','password','login']);
        self::options($input->password ?? new stdClass(), ['iterations']);
        if (isset($input->resolver) && !in_array($input->resolver->returns ?? null, ['create','fail','existing','none','not_checked'], true)) {
            throw new InvalidArgumentException('Unsupported resolver configuration');
        }
        $options = $input->lockout ?? new stdClass();
        self::options($options, ['max_attempts', 'lock_duration_ms', 'store']);
        $store = $options->store ?? new stdClass();
        self::options($store, ['max_entries', 'ttl_ms']);
        $limits = [];
        foreach (['max_entries' => 'maxEntries', 'ttl_ms' => 'ttlMs'] as $name => $target) {
            if (property_exists($store, $name)) {
                $limits[$target] = $store->$name === 'unbounded' ? null : $store->$name;
            }
        }
        $this->store = new MemoryLockoutStore($this->clock, ...$limits);
        $limits = [];
        if (isset($options->max_attempts)) {
            $limits['maxAttempts'] = $options->max_attempts;
        }
        if (isset($options->lock_duration_ms)) {
            $limits['lockDurationMs'] = $options->lock_duration_ms === 'unbounded' ? PHP_INT_MAX : $options->lock_duration_ms;
        }
        $this->lockout = new DefaultAccountLockout($this, $this->clock, ...$limits);
        $this->arm($input->faults ?? new stdClass());
    }

    private function arm(stdClass $faults): void
    {
        self::options($faults, ['passkey_store.list', 'passkey_store.find', 'passkey_store.add', 'passkey_store.record_use', 'passkey_store.rename', 'passkey_store.remove', 'challenge_store.put', 'challenge_store.take','mfa_store.get','mfa_store.advance','mfa_store.confirm','mfa_store.disable','mfa_store.rotate_recovery','mfa_store.spend_recovery','users.get_legacy_credential','users.clear_legacy_credential','users.replace_credential','otp_store.create','otp_store.consume','otp_store.find_active','otp_store.invalidate','otp_store.invalidate_by_id','otp_store.record_attempt','users.find_by_email','users.email_of','users.mark_email_verified','users.reset_credential','token_store.replace_pending','token_store.save','token_store.delete_by_subject','token_store.get','token_store.mark_consumed','delivery.send','users.create','users.get_credential','users.find_by_identifier','rate_store.increment','rate_store.reset','lockout_store.get', 'lockout_store.increment', 'lockout_store.release', 'lockout_store.clear', 'lockout_store.lock']);
        foreach ($faults as $fault) {
            self::options($fault, ['error','plain', 'after', 'times', 'before', 'refuse', 'optional']);
        }
        $this->faults = (array) $faults;
        $this->visits = $this->fired = [];
    }

    public function hit(string $method): bool
    {
        $point = str_contains($method, '.') ? $method : 'lockout_store.' . $method;
        $fault = $this->faults[$point] ?? null;
        if ($fault === null) {
            return false;
        }
        $visits = $this->visits[$point] ?? 0;
        $this->visits[$point] = $visits + 1;
        $hits = $this->fired[$point] ?? 0;
        if ($visits < ($fault->after ?? 0) || $hits >= ($fault->times ?? PHP_INT_MAX)) {
            return false;
        }
        $this->fired[$point] = $hits + 1;
        foreach ($fault->before ?? [] as $step) {
            if (isset($step->clock)) {
                $this->move($step->clock);
            } else {
                $this->before[] = ['op' => $step->call] + $this->answer($step->call, $step->args);
            }
        }
        if (isset($fault->error)) {
            throw new IdentityError(IdentityErrorCode::from($fault->error));
        }
        if ($fault->plain ?? false) {
            throw new RuntimeException('Injected storage failure');
        }
        return $fault->refuse ?? false;
    }

    public function get(string $userId, DateTimeImmutable $now): ?LockoutRecord
    {
        $this->hit('get');
        return $this->store->get($userId, $now);
    }

    public function increment(string $userId, DateTimeImmutable $now): LockoutRecord
    {
        $this->hit('increment');
        return $this->store->increment($userId, $now);
    }

    public function set(string $userId, LockoutRecord $record): void
    {
        $this->store->set($userId, $record);
    }

    public function lock(string $userId, LockoutRecord $record, DateTimeImmutable $now): ?DateTimeImmutable
    {
        return $this->hit('lock') ? null : $this->store->lock($userId, $record, $now);
    }

    public function release(string $userId, int $maxAttempts, DateTimeImmutable $now): void
    {
        $this->hit('release');
        $this->store->release($userId, $maxAttempts, $now);
    }

    public function clear(string $userId): void
    {
        $this->hit('clear');
        $this->store->clear($userId);
    }

    private function move(stdClass $input): int
    {
        $now = $input->set_ms ?? (Database::ms($this->clock->now()) + $input->advance_ms);
        $this->clock->set(Database::instant($now));
        return $now;
    }

    private function answer(string $op, stdClass $args): array
    {
        try {
            $user = $args->user ?? '';
            $result = str_starts_with($op, 'mfa') ? $this->mfa($op, $args) : match ($op) {
                'external.start','external.finish','external.alter_transient' => $this->external->call($op, $args),
                'passkeys.start_registration','passkeys.start_authentication','passkeys.finish_registration','passkeys.finish_authentication','passkeys.list','passkeys.rename','passkeys.remove' => $this->passkeys($op, $args),
                'request_sign_in_link' => $this->service()->requestSignInLink($args->email, $args->binding),
                'consume_sign_in_link' => $this->service()->consumeSignInLink(new Secret($args->token), $args->nonce === null ? null : new Secret($args->nonce), $args->require_binding),
                'request_sign_in_code' => $this->service()->requestSignInCode($args->email),
                'verify_sign_in_code' => $this->service()->verifySignInCode($args->email, new Secret($args->code)),
                'request_password_reset' => $this->service()->requestPasswordReset($args->email),
                'request_account_unlock' => $this->service()->requestAccountUnlock($user, $args->email),
                'request_email_verification' => $this->service()->requestEmailVerification($user, $args->email),
                'reset_password' => ['user_id' => $this->service()->resetPassword(new Secret($args->token), new Secret($args->password))],
                'verify_email' => $this->service()->verifyEmail(new Secret($args->token), $args->session_user),
                'unlock_account' => $this->service()->unlockAccount(new Secret($args->token)),
                'users.import' => ['user_id' => $this->users->import(['login' => $args->login,'email' => $args->email], new Secret($args->legacy))->id()],
                'users.seed' => ['user_id' => $this->users->seed($args->login, $args->email, null)->id()],
                'users.get' => $this->users->info($args->id),
                'sign_up' => ['user_id' => $this->service()->signUp(['login' => $args->login === '' ? null : $args->login,'email' => $args->email === '' ? null : $args->email], new Secret($args->password))->id()],
                'sign_in' => ['user_id' => $this->service()->signIn($args->identifier, new Secret($args->password))?->id()],
                'reset_sign_in_throttle' => $this->service()->resetSignInThrottle($args->identifier),
                'rate_store.size' => ['size' => $this->rates->size()],
                'rate_store.increment' => $this->rates->increment($args->key, $args->window_ms, $args->at_ms),
                'rate.check' => $this->limiter($this->config->rate_limit)->check($args->key),
                'rate.reset' => $this->limiter($this->config->rate_limit)->reset($args->key),

                'lockout_store.size' => ['size' => $this->store->count()],
                'lockout_store.increment' => $this->increment($user, Database::instant($args->at_ms)),
                'lockout_store.get' => $this->get($user, Database::instant($args->at_ms)),
                'lockout.reserve' => $this->lockout->reserveAttempt($user),
                'lockout.status' => $this->lockout->status($user),
                'lockout.release' => $this->lockout->releaseAttempt($user),
                'lockout.reset' => $this->lockout->reset($user),
                default => throw new BadMethodCallException('Unsupported identity operation'),
            };
        } catch (\Udibo\OAuth2\Identity\ExternalAuthError $e) {
            return ['error' => ['code' => $e->error->value,'message' => $e->getMessage()]];
        } catch (IdentityError $e) {
            return ['error' => array_filter(['code' => $e->error->value,'status' => $e->getCode(),'retry_after_ms' => $e->retryAfterMs])];
        } catch (RuntimeException) {
            return ['error' => ['code' => 'unexpected']];
        }
        if ($result instanceof LockoutRecord || $result instanceof LockoutStatus || $result instanceof LockoutFailureResult) {
            $ok = ['failures' => $result->failures, 'locked_until_ms' => $result->lockedUntil === null ? null : Database::ms($result->lockedUntil)];
            if (!$result instanceof LockoutRecord) {
                $ok['locked'] = $result->locked;
            }
            if ($result instanceof LockoutFailureResult) {
                $ok['just_locked'] = $result->justLocked;
            }
        } elseif ($op === 'verify_sign_in_code') {
            $ok = $result === null ? ['status' => 'invalid'] : ['status' => 'success','user_id' => $result->userId];
        } elseif ($result instanceof SignInLinkConsumed) {
            $ok = ['status' => 'success','user_id' => $result->userId,'email' => $result->email];
        } elseif ($result instanceof SignInLinkRefusal || $result instanceof LinkRefusal || $result instanceof UnlockRefusal) {
            $ok = ['status' => $result->value];
        } elseif ($result instanceof AccountUnlocked || $result instanceof EmailVerified) {
            $ok = ['status' => 'success','user_id' => $result->userId];
            if ($result instanceof EmailVerified) {
                $ok['email'] = $result->email;
            }
        } elseif ($result instanceof RateLimitWindow) {
            $ok = ['count' => $result->count,'reset_at_ms' => $result->resetAtMs];
        } elseif ($op === 'rate.check') {
            $ok = ['allowed' => $result->allowed,'remaining' => $result->remaining,'retry_after_ms' => $result->retryAfterMs,'reset_at_ms' => $result->resetAtMs];
        } else {
            $ok = in_array($op, ['request_sign_in_code','request_sign_in_link','request_password_reset','request_account_unlock','request_email_verification','rate.reset','reset_sign_in_throttle','lockout.reset', 'lockout.release'], true) ? new stdClass() : $result;
        }
        return ['ok' => $ok, 'now_ms' => Database::ms($this->clock->now())];
    }

    private function call(stdClass $input): array
    {
        $this->before = $this->events = [];
        $this->waited = 0;
        $result = $this->answer($input->op, $input->args);
        $result['outbox'] = $this->outbox;
        $this->outbox = [];
        if ($this->external !== null) {
            $result['unmapped'] = $this->external->unmapped;
        }
        $result['events'] = $this->events;
        $result['waited_ms'] = $this->waited;
        if ($this->before !== []) {
            $result['before_answers'] = $this->before;
        }
        return $result;
    }

    public function dispatch(string $method, string $path, stdClass $body): array
    {
        if ($method === 'GET' && $path === 'faults') {
            return [200, ['fired' => (object) $this->fired]];
        }
        if ($method !== 'POST') {
            return [405, []];
        }
        try {
            switch ($path) {
                case 'configure':
                    $this->configure($body);
                    return [204, []];
                case 'faults':
                    $this->arm($body);
                    return [204, []];
                case 'clock':
                    return [200, ['now_ms' => $this->move($body)]];
                case 'call':
                    return [200, $this->call($body)];
                case 'batch':
                    return [200, ['answers' => array_map($this->call(...), $body->calls)]];
                case 'parallel':
                    $tasks = [];
                    foreach ($body->calls as $call) {
                        $task = new Fiber(function () use ($call) {
                            Fiber::suspend();
                            return $this->call($call);
                        });
                        $task->start();
                        $tasks[] = $task;
                    }
                    return [200, ['answers' => array_map(static function (Fiber $task) {
                        $task->resume();
                        return $task->getReturn();
                    }, $tasks)]];
                default:
                    return [404, []];
            }
        } catch (BadMethodCallException) {
            return [404, []];
        } catch (InvalidArgumentException|TypeError) {
            return [400, ['error' => 'invalid identity configuration or call']];
        }
    }

    /** Private SQLite state only. No request accepts serialized input. */
    public function snapshot(): string
    {
        return base64_encode(serialize($this));
    }

    public static function restore(string $snapshot): self
    {
        $value = unserialize(base64_decode($snapshot, true), ['allowed_classes' => [
            FixtureKeyCache::class,\Udibo\OAuth2\Client\MemoryDiscoveryCache::class,\Udibo\OAuth2\Client\DiscoveryCacheEntry::class,\Udibo\OAuth2\Client\DiscoveryPolicy::class,ExternalFixture::class,ScenarioPasskeys::class,MemoryPasskeyStore::class,MemoryPasskeyChallengeStore::class,Passkey::class,PasskeyChallenge::class,PasskeyCeremonyKind::class,ScenarioMfa::class,ScenarioCodes::class,ScenarioLinks::class,ScenarioUsers::class,IdentityUser::class,PasswordHashParams::class,MemoryRateLimitStore::class,RateLimitWindow::class,self::class, ManualClock::class, DateTimeImmutable::class, stdClass::class,
            DefaultAccountLockout::class, MemoryLockoutStore::class, LockoutRecord::class,
        ]]);
        return $value instanceof self ? $value : throw new UnexpectedValueException('Invalid test snapshot');
    }
}

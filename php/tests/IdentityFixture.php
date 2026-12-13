<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{IdentityUser, PasswordCredential};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\MemoryIdentityUserStore;

trait IdentityFixture
{
    use Udibo\OAuth2\Testing\Contract\IdentityUserStoreContract;

    private int $sessionSequence = 0;

    protected function identityProfile(int $sequence): array
    {
        $email = "account$sequence@example.invalid";
        $login = "account$sequence";
        return ['profile' => ['email' => $email,'login' => $login],'identifier' => $login,'email' => $email];
    }

    protected function importedIdentity(int $sequence, ?Secret $hash): IdentityUser
    {
        $store = $this->identityUsers();
        $user = $store->import($this->identityProfile($sequence)['profile'], $hash ?? new Secret('temporary'));
        if ($hash === null) {
            $store->clearLegacyCredential($user->id());
        }
        return $user;
    }

    protected function setIdentityEmail(string $id, string $email): void
    {
        $this->identityUsers()->changeEmail($id, $email);
    }

    protected function isIdentityVerified(string $id): bool
    {
        foreach ([1,2] as $i) {
            $user = $this->identityUsers()->findByIdentifier($this->identityProfile($i)['identifier']);
            if ($user?->id() === $id) {
                return $user->emailVerified;
            }
        }
        throw new LogicException('Account not found');
    }

    protected function startIdentitySession(string $id): string
    {
        $key = 'session-' . ++$this->sessionSequence;
        $this->addIdentitySession($id, new Udibo\OAuth2\Identity\SessionSummary($key, $this->clock->now(), $this->clock->now()), new DateTimeImmutable('@160'));
        return $key;
    }

    protected function identitySessionLive(string $userId, string $id): bool
    {
        return $this->liveIdentitySession($userId, $id);
    }
}

final class IdentityFault
{
    public ?string $step = null;

    public function check(string $step): void
    {
        if ($this->step === $step) {
            $this->step = null;
            throw new RuntimeException("Injected $step fault");
        }
    }
}

final class FailingIdentityStatement extends PDOStatement
{
    protected function __construct(private readonly IdentityFault $fault) {}

    public function execute(?array $params = null): bool
    {
        $result = parent::execute($params);
        foreach (['credential' => 'SET native_data =','legacy' => 'SET imported =','sessions' => 'SET revoked ='] as $step => $sql) {
            if (str_contains($this->queryString, $sql)) {
                $this->fault->check($step);
            }
        }
        return $result;
    }
}

final class FailingIdentityStore extends MemoryIdentityUserStore
{
    public IdentityFault $fault;

    public function setCredential(string $userId, #[SensitiveParameter] PasswordCredential $credential): void
    {
        parent::setCredential($userId, $credential);
        $this->fault->check('credential');
    }

    public function clearLegacyCredential(string $userId): void
    {
        parent::clearLegacyCredential($userId);
        $this->fault->check('legacy');
    }
}

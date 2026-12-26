<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthorizationCode, DeviceAuthorization, ClientInterface, Expiry, RefreshToken, Secret, Token, TokenTypeHint, UserInterface};

/**
 * Common atomic operations for the memory and PDO stores.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements RefreshTokenStoreInterface<TClient,TUser>
 * @implements DeviceCodeTokenStoreInterface<TClient,TUser>
 * @implements AuthorizationCodeTokenStoreInterface<TClient,TUser>
 */
abstract readonly class ReferenceTokenStore implements RefreshTokenStoreInterface, AuthorizationCodeTokenStoreInterface, DeviceCodeTokenStoreInterface
{
    /**
     * @internal
     * @param ClientServiceInterface<TClient,TUser> $clients
     * @param UserServiceInterface<TUser> $users
     */
    protected function __construct(
        private TokenRowsInterface $rows,
        private ClientServiceInterface $clients,
        private UserServiceInterface $users,
        private ClockInterface $clock,
    ) {}

    /** Save a digest-only access record. */
    final public function save(#[\SensitiveParameter] Token $token): Token
    {
        $record = StoredToken::snapshot($token);
        $this->rows->atomic(fn() => $this->rows->insert($record, true));
        return $token;
    }

    /** Save a pair while respecting a previously revoked family. */
    final public function saveRefreshToken(#[\SensitiveParameter] RefreshToken $token): RefreshToken
    {
        $record = StoredToken::snapshot($token);
        $this->rows->atomic(function () use ($record): void {
            $key = TokenIndex::Family->key($record);
            $this->rows->insert($record, $key === null || !$this->rows->familyBlocked($key));
        });
        return $token;
    }

    /** Look up a live access credential and check all exchanged ancestors. */
    final public function getToken(#[\SensitiveParameter] string $accessToken): ?Token
    {
        $row = $this->lookup(TokenIndex::Access, $accessToken);
        if ($row === null || !$row->live) {
            return null;
        }
        $seen = [$row->token->accessHash => true];
        $parent = $row->token->exchangedFrom;
        while ($parent !== null) {
            if (isset($seen[$parent])) {
                return null;
            }
            $seen[$parent] = true;
            $ancestor = $this->rows->matching(TokenIndex::Access, $parent)[0] ?? null;
            if ($ancestor === null || !$ancestor->live) {
                return null;
            }
            $parent = $ancestor->token->exchangedFrom;
        }
        return $this->hydrate($row->token, $accessToken);
    }

    /** Resolve live refresh credentials without recovering their paired access bytes. */
    final public function getRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken
    {
        return $this->refresh($refreshToken, true);
    }

    /** Resolve only a spent credential. */
    final public function getRevokedRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken
    {
        return $this->refresh($refreshToken, false);
    }

    /** @return RefreshToken<TClient,TUser>|null */
    private function refresh(#[\SensitiveParameter] string $value, bool $live): ?RefreshToken
    {
        $row = $this->lookup(TokenIndex::Refresh, $value);
        if ($row === null || $row->live !== $live) {
            return null;
        }
        $record = $row->token;
        $access = $this->hydrate($record, '');
        return $access === null ? null : new RefreshToken($access, new Secret($value), $record->refreshExpiry, $record->familyId, $record->familyCreatedAt, $row->rotatedAt, $record->refreshScope);
    }

    /** @return Token<TClient,TUser>|null */
    private function hydrate(StoredToken $record, #[\SensitiveParameter] string $value): ?Token
    {
        $client = $this->clients->get($record->clientId);
        $user = $record->userId === null ? null : $this->users->get($record->userId);
        if ($client?->registration()->id !== $record->clientId || $user?->id() !== $record->userId) {
            return null;
        }
        return new Token(
            new Secret($value),
            $client,
            $user,
            $record->accessExpiry,
            $record->scope,
            $record->resource,
            claims: $record->delegation === null ? null : (object) ['may_act' => json_decode($record->delegation, flags: JSON_THROW_ON_ERROR)],
            authenticationContext: $record->context,
            actor: $record->actor,
            exchangedFrom: $record->exchangedFrom,
            confirmation: $record->confirmation,
        );
    }

    private function lookup(TokenIndex $index, #[\SensitiveParameter] string $value): ?TokenRow
    {
        if ($value === '' || $value === Secret::PLACEHOLDER) {
            return null;
        }
        return $this->rows->matching($index, hash('sha256', $value))[0] ?? null;
    }

    /** Retire a live pair exactly once, retaining the refresh tombstone. */
    final public function revoke(#[\SensitiveParameter] string $value, TokenTypeHint $tokenType): bool
    {
        $index = $tokenType === TokenTypeHint::AccessToken ? TokenIndex::Access : TokenIndex::Refresh;
        if ($value === '' || $value === Secret::PLACEHOLDER) {
            return false;
        }
        $hash = hash('sha256', $value);
        return $this->rows->atomic(function () use ($hash, $index): bool {
            $row = $this->rows->matching($index, $hash)[0] ?? null;
            return $row !== null && $row->live && $this->rows->retire($row->token->accessHash);
        });
    }

    /** Claim the parent before inserting the successor, rolling back both on failure. */
    final public function rotate(#[\SensitiveParameter] RefreshToken $current, #[\SensitiveParameter] RefreshToken $next): ?RefreshToken
    {
        if ($current->refreshToken->expose() === '') {
            return null;
        }
        $hash = hash('sha256', $current->refreshToken->expose());
        $record = StoredToken::snapshot($next);
        $now = $this->clock->now();
        $won = $this->rows->atomic(function () use ($hash, $record, $now): bool {
            $key = TokenIndex::Family->key($record);
            if ($key !== null && $this->rows->familyBlocked($key)) {
                return false;
            }
            $parent = $this->rows->matching(TokenIndex::Refresh, $hash)[0] ?? null;
            if ($parent === null || !$parent->live || $parent->token->clientId !== $record->clientId || $parent->token->userId !== $record->userId
                || ($parent->token->familyId !== null && $parent->token->familyId !== $record->familyId)
                || !$this->rows->retire($parent->token->accessHash, $now, $parent->token->linkFamily($record))) {
                return false;
            }
            $this->rows->insert($record, true);
            return true;
        });
        return $won ? $next : null;
    }

    /** Count only unspent, unexpired refresh tokens. */
    final public function hasLiveRefreshToken(string $familyId): bool
    {
        $now = $this->clock->now();
        foreach ($this->rows->matching(TokenIndex::Family, hash('sha256', $familyId)) as $row) {
            if ($row->live && $row->token->refreshHash !== null && !Expiry::stored($row->token->refreshExpiry, $now)) {
                return true;
            }
        }
        return false;
    }

    /** Check the actual stored timestamp rather than one supplied by the caller. */
    final public function isWithinReplayGrace(#[\SensitiveParameter] RefreshToken $tombstone, float $graceSeconds): bool
    {
        $stamp = $this->lookup(TokenIndex::Refresh, $tombstone->refreshToken->expose())?->rotatedAt;
        if ($stamp === null || !is_finite($graceSeconds) || $graceSeconds < 0) {
            return false;
        }
        $age = Database::ms($this->clock->now()) - Database::ms($stamp);
        return $age >= 0 && $age <= $graceSeconds * 1000;
    }

    /** Block a family even when it currently has no live credentials. */
    final public function revokeFamily(string $familyId): bool
    {
        return $this->rows->atomic(fn(): bool => $this->block(hash('sha256', $familyId)));
    }

    private function block(string $key): bool
    {
        $this->rows->familyBlocked($key, true);
        $removed = false;
        foreach ($this->rows->matching(TokenIndex::Family, $key) as $row) {
            if ($row->live && $this->rows->retire($row->token->accessHash)) {
                $removed = true;
            }
        }
        return $removed;
    }

    /** Block every family linked to the user, including earlier tombstones. */
    final public function revokeByUser(string $userId): bool
    {
        return $this->rows->atomic(fn(): bool => $this->revokeRows($this->rows->matching(TokenIndex::User, hash('sha256', $userId))));
    }

    /**
     * End tokens and rotated descendants only for a matching code, client and verifier.
     * @param TClient|null $client
     */
    final public function revokeCode(#[\SensitiveParameter] string $code, ?ClientInterface $client = null, #[\SensitiveParameter] ?string $codeVerifierHash = null): bool
    {
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            return false;
        }
        $hash = hash('sha256', $code);
        $clientId = $client?->registration()->id;
        return $this->rows->atomic(function () use ($hash, $clientId, $codeVerifierHash): bool {
            $rows = $this->rows->matching(TokenIndex::Code, $hash);
            if ($rows === []) {
                return false;
            }
            foreach ($rows as $row) {
                $stored = $row->token;
                if (($clientId !== null && $clientId !== $stored->clientId)
                    || ($codeVerifierHash !== null && ($stored->verifierHash === null || !hash_equals($stored->verifierHash, $codeVerifierHash)))) {
                    return false;
                }
            }
            $this->revokeRows($rows);
            $this->rows->forgetCode($hash);
            return true;
        });
    }

    /** @param list<TokenRow> $rows */
    private function revokeRows(array $rows): bool
    {
        $families = [];
        $removed = false;
        foreach ($rows as $row) {
            $key = TokenIndex::Family->key($row->token);
            if ($key !== null) {
                $families[$key] = true;
            } elseif ($row->live && $this->rows->retire($row->token->accessHash)) {
                $removed = true;
            }
        }
        ksort($families);
        foreach (array_keys($families) as $key) {
            if ($this->block($key)) {
                $removed = true;
            }
        }
        return $removed;
    }

    /**
     * Create the matching code service. With PDO, install schema/codes.sql before first use.
     * @return AuthorizationCodeServiceInterface<TClient,TUser>
     */
    final public function authorizationCodes(int $lifetimeSeconds = 600, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): AuthorizationCodeServiceInterface
    {
        return new ReferenceAuthorizationCodeService($this->rows, $this->clients, $this->users, $this->clock, $lifetimeSeconds, $engine);
    }

    /** Commit the claim and token together using the credential presented at the endpoint. */
    final public function exchangeCode(#[\SensitiveParameter] string $code, #[\SensitiveParameter] AuthorizationCode $authorizationCode, #[\SensitiveParameter] Token|RefreshToken $token): Exchanged|Claimed
    {
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            return Claimed::AlreadyUsed;
        }
        $hash = hash('sha256', $code);
        $record = StoredToken::snapshot($token, $hash);
        return $this->commitExchange($hash, $record, $token, false);
    }

    /**
     * Use the matched device service. Install schema/devices.sql on PDO.
     * @return DeviceAuthorizationServiceInterface<TClient,TUser>
     */
    final public function devices(int $lifetimeSeconds = 1800, int $intervalSeconds = 5, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): DeviceAuthorizationServiceInterface
    {
        return new ReferenceDeviceAuthorizationService($this->rows, $this->clients, $this->users, $this->clock, $lifetimeSeconds, $intervalSeconds, $engine);
    }

    /** Consume both indexes by the presented device code at the token commit. */
    final public function exchangeDeviceCode(#[\SensitiveParameter] string $deviceCode, #[\SensitiveParameter] DeviceAuthorization $authorization, #[\SensitiveParameter] Token|RefreshToken $token): Exchanged|Claimed
    {
        if ($deviceCode === '' || $deviceCode === Secret::PLACEHOLDER) {
            return Claimed::AlreadyUsed;
        }
        return $this->commitExchange(hash('sha256', $deviceCode), StoredToken::snapshot($token), $token, true);
    }

    /**
     * @template T of Token<TClient,TUser>|RefreshToken<TClient,TUser>
     * @param T $token
     * @return Exchanged<T>|Claimed
     */
    private function commitExchange(string $hash, StoredToken $record, #[\SensitiveParameter] Token|RefreshToken $token, bool $device): Exchanged|Claimed
    {
        $issued = $this->rows->atomic(function () use ($hash, $record, $device): bool {
            $won = $device ? $this->rows->claimDevice($hash, false) : $this->rows->claimCode($hash);
            if (!$won) {
                return false;
            }
            $family = TokenIndex::Family->key($record);
            if ($family !== null && $this->rows->familyBlocked($family)) {
                throw new \RuntimeException('Cannot issue into a blocked token family');
            }
            $this->rows->insert($record, true);
            return true;
        });
        return $issued ? new Exchanged($token) : Claimed::AlreadyUsed;
    }
}

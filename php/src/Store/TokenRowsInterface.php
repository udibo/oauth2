<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Mutations occur inside an atomic operation on a single handle. */
interface TokenRowsInterface
{
    /**
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    public function atomic(#[\SensitiveParameter] \Closure $operation): mixed;

    /** @return list<TokenRow> */
    public function matching(TokenIndex $index, string $hash): array;

    public function insert(StoredToken $token, bool $live): void;

    public function retire(string $accessHash, ?\DateTimeImmutable $rotatedAt = null, ?StoredToken $linked = null): bool;

    public function forgetCode(string $hash): void;

    public function familyBlocked(string $key, bool $block = false): bool;

    public function code(string $hash): ?string;

    public function saveCode(StoredAuthorizationCode $code): void;

    public function claimCode(string $hash): bool;

    public function device(string $hash, bool $byUserCode): ?StoredDevice;

    public function saveDevice(StoredDevice $device, bool $update = false): void;

    public function claimDevice(string $hash, bool $byUserCode): bool;
}

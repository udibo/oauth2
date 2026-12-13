<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\AuthRequestRecord;

/** Pending authorization requests for a private client session. Check the lifetime again at the callback. */
interface AuthRequestStorageInterface
{
    /** Read a pending request without claiming it. */
    public function get(#[\SensitiveParameter] string $state): ?AuthRequestRecord;

    /** Store or replace the record for a newly issued state. */
    public function set(#[\SensitiveParameter] string $state, #[\SensitiveParameter] AuthRequestRecord $value): void;

    /** Atomically remove and return the request to one caller at most. */
    public function take(#[\SensitiveParameter] string $state): ?AuthRequestRecord;

    /** Discard a pending request. */
    public function delete(#[\SensitiveParameter] string $state): void;

    /** Discard this client's requests. Shared stores may instead prune only expired requests. */
    public function clear(): void;
}

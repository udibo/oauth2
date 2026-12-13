<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\{Database, LockoutStoreInterface, LockoutRecord};

function lockoutWorker(LockoutStoreInterface $store, string $action, int $index, DateTimeImmutable $now): ?int
{
    if ($action === 'lock') {
        $result = $store->lock('A', new LockoutRecord(1, Database::instant(Database::ms($now) + 1000 + $index)), $now);
        return $result === null ? null : Database::ms($result);
    }
    if ($action === 'release' || ($action === 'mixed' && $index % 2 === 0)) {
        $store->release('A', 3, $now);
        return null;
    }
    return $store->increment('A', $now)->failures;
}

<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\{TokenFlowRecord, TokenFlowStoreInterface};

function flowWorker(TokenFlowStoreInterface $store, string $operation, string $hash, int $index): bool
{
    if ($operation === 'claim') {
        return $store->markConsumed($hash, new DateTimeImmutable('@' . (125 + $index)));
    }
    $store->replacePending(new TokenFlowRecord($hash, 'password-reset', 'user-1', new DateTimeImmutable('@180'), new DateTimeImmutable('@120')));
    return true;
}

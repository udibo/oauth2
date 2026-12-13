<?php

declare(strict_types=1);

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\MfaStoreInterface;

function mfaWorker(MfaStoreInterface $store, string $action, array|string|int $value): bool
{
    return match ($action) {
        'activate' => $store->activateTotp('alice', new Secret($value[0]), $value[1]),
        'advance' => $store->advanceLastStep('alice', $value),
        'consume' => $store->consumeRecoveryHash('alice', $value),
    };
}

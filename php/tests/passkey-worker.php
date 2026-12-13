<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\{Passkey, PasskeyStoreInterface, PasskeyUse};

function passkeyWorker(PasskeyStoreInterface $store, string $action, int $index): bool|string
{
    $time = new DateTimeImmutable('@123');
    if ($action === 'use') {
        return $store->recordUse('cred-a', new PasskeyUse(0, $index + 1, false, $time));
    }
    $id = $action === 'limit' ? "cred-$index" : 'cred-a';
    $owner = $action === 'owners' ? "owner-$index" : 'user-1';
    $key = new Passkey($id, $owner, 'login.example.com', "\1\2\3\4", 0, ['internal'], '00000000-0000-0000-0000-000000000000', true, true, 'Laptop', $time);
    return $store->addPasskey($key, $action === 'limit' ? 3 : 25)->value;
}

<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\PdoWindowStore;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';
ini_set('display_errors', 'stderr');

[$dsn, $key, $expiry, $window, $now, $index] = json_decode(fgets(STDIN), flags: JSON_THROW_ON_ERROR);
$pdo = new PDO($dsn, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
$clock = new ManualClock(new DateTimeImmutable('@123'));
$store = $expiry === 'challenge' ? new Udibo\OAuth2\Store\PdoPasskeyChallengeStore($pdo, $clock) : new PdoWindowStore($pdo, $clock);
if ($expiry === 'maintenance' && $index > 0) {
    $expiry = $window === 'code' ? 'exchange-code' : 'device-action';
    $window = 'exchange';
}
if (in_array($expiry, ['revoke', 'rotate', 'compete', 'device-action', 'exchange-code', 'claim-code'], true)) {
    $users = new Udibo\OAuth2\Store\PdoUserService($pdo);
    $clients = new Udibo\OAuth2\Store\PdoClientService($pdo, $users);
    $tokens = new Udibo\OAuth2\Store\PdoTokenStore($pdo, $clients, $users, $clock);
}
if (in_array($expiry, ['revoke', 'rotate', 'compete'], true)) {
    $parent = $tokens->getRefreshToken($key) ?? throw new RuntimeException('Missing parent');
    $name = $expiry === 'compete' ? 'successor' : "next-$index";
    $next = new Udibo\OAuth2\RefreshToken(
        new Udibo\OAuth2\Token(new Udibo\OAuth2\Secret($name), $parent->token->client, $parent->token->user),
        new Udibo\OAuth2\Secret('r-' . $name),
        $parent->refreshTokenExpiresAt,
        $parent->familyId,
        $parent->familyCreatedAt,
    );
}
if ($expiry === 'device-action') {
    $devices = $tokens->devices();
    $deviceKey = $index % 2 === 0 ? Udibo\OAuth2\DeviceAuthorizationKey::device('device') : Udibo\OAuth2\DeviceAuthorizationKey::user('user');
    if ($window === 'exchange') {
        $record = $devices->getByDeviceCode('device') ?? throw new RuntimeException('Missing device');
        $candidate = new Udibo\OAuth2\Token(new Udibo\OAuth2\Secret("device-access-$index"), $record->client, $record->user);
    } elseif ($window !== 'claim' && ($window !== 'mixed' || $index !== 0)) {
        $owner = $users->get('ut-' . ($index + 1)) ?? throw new RuntimeException('Missing owner');
    }
}
if ($expiry === 'exchange-code' || $expiry === 'claim-code') {
    $codes = $tokens->authorizationCodes();
    $code = $codes->get($key) ?? throw new RuntimeException('Missing authorization');
    $candidate = new Udibo\OAuth2\Token(new Udibo\OAuth2\Secret("access-$index"), $code->client, $code->user);
}
if ($expiry === 'request') {
    $requests = new Udibo\OAuth2\Store\PdoAuthRequestStorage($pdo, $clock, 'owner', new Udibo\OAuth2\Secret(str_repeat('t', 32)));
}
if ($expiry === 'lockout') {
    require_once __DIR__ . '/LockoutWorkers.php';
    $lockouts = new Udibo\OAuth2\Store\PdoLockoutStore($pdo);
}
if ($expiry === 'flow') {
    require_once __DIR__ . '/flow-worker.php';
    $flows = new Udibo\OAuth2\Store\PdoTokenFlowStore($pdo, new Udibo\OAuth2\Secret(str_repeat('f', 32)));
}
if ($expiry === 'identity-upgrade') {
    $identities = new Udibo\OAuth2\Store\PdoIdentityUserStore($pdo, $clock, new Udibo\OAuth2\Secret(str_repeat('u', 32)));
    $decode = static fn(array $data) => new Udibo\OAuth2\Identity\PasswordCredential(new Udibo\OAuth2\Secret($data[0]), $data[1], new Udibo\OAuth2\Identity\PasswordHashParams($data[2], $data[3]));
    $expected = $window === null ? null : $decode($window);
    $replacement = $decode($now[$index]);
}
if ($expiry === 'identity-session') {
    $sessions = new Udibo\OAuth2\Store\PdoIdentitySessionService($pdo, $clock);
}
if ($expiry === 'passkeys') {
    require_once __DIR__ . '/passkey-worker.php';
    $passkeys = new Udibo\OAuth2\Store\PdoPasskeyStore($pdo);
}
if ($expiry === 'mfa') {
    require_once __DIR__ . '/mfa-worker.php';
    $mfa = new Udibo\OAuth2\Store\PdoMfaStore($pdo, new Udibo\OAuth2\Secret(str_repeat('m', 32)));
}
if ($expiry === 'otp') {
    $otps = new Udibo\OAuth2\Store\PdoOtpStore($pdo);
}
echo "ready\n";
if (fgets(STDIN) !== "go\n") {
    throw new RuntimeException('Barrier closed');
}
if ($expiry === 'maintenance') {
    $clock->set(new DateTimeImmutable('@724'));
    $result = (new Udibo\OAuth2\Store\PdoMaintenance($pdo, $clock))->pruneExpired(1) === 1;
} elseif ($expiry === 'browser') {
    $sessions = new Udibo\OAuth2\Bff\PdoSessionStore($pdo, $clock, 'browser', new Udibo\OAuth2\Secret(str_repeat('k', 32)), 60);
    try {
        $sessions->withRefreshLock($key, function ($lease) use ($sessions, $key, $now, $window, &$result) {
            $record = $sessions->read($key);
            $result = (int) $record->tokens->accessToken->expose();
            usleep(50000);
            if ($window && is_file($now)) {
                unlink($now);
                throw new DomainException();
            }
            $tokens = new Udibo\OAuth2\Client\TokenBundle(new Udibo\OAuth2\Secret((string) ($result + 1)), 'Bearer');
            $lease->update(new Udibo\OAuth2\Bff\SessionData($tokens, $record->createdAt, $record->updatedAt));
        });
    } catch (DomainException) {
    }
} elseif ($expiry === 'compete' && $index === 1) {
    $result = match ($window) {
        'family' => $tokens->revokeFamily('family'),
        'user' => $tokens->revokeByUser('ut-1'),
        'code' => $tokens->revokeCode('code'),
        'revoke' => $tokens->revoke($key, Udibo\OAuth2\TokenTypeHint::RefreshToken)
            || ($tokens->getRevokedRefreshToken($key)?->rotatedAt !== null && $tokens->revokeFamily('family')),
    };
} elseif ($expiry === 'revoke') {
    $result = $tokens->revoke($key, Udibo\OAuth2\TokenTypeHint::RefreshToken);
} elseif ($expiry === 'rotate' || $expiry === 'compete') {
    $result = $tokens->rotate($parent, $next) !== null;
} elseif ($expiry === 'device-action') {
    if ($window === 'exchange') {
        $result = $tokens->exchangeDeviceCode('device', $record, $candidate) instanceof Udibo\OAuth2\Store\Exchanged;
    } elseif ($window === 'claim' || ($window === 'mixed' && $index === 0)) {
        $result = $devices->revoke($deviceKey);
    } else {
        try {
            $result = $devices->approve($deviceKey, $owner)->authorized;
        } catch (DomainException) {
            $result = false;
        }
    }
} elseif ($expiry === 'exchange-code') {
    $result = $tokens->exchangeCode($key, $code, $candidate) instanceof Udibo\OAuth2\Store\Exchanged;
} elseif ($expiry === 'claim-code') {
    $result = $codes->revoke($key);
} elseif ($expiry === 'lockout') {
    $result = lockoutWorker($lockouts, $window, $index, Udibo\OAuth2\Store\Database::instant($now));
} elseif ($expiry === 'flow') {
    $result = flowWorker($flows, $window, $key[$index], $index);
} elseif ($expiry === 'identity-upgrade') {
    $result = $identities->replaceCredential($key, $expected, $replacement);
} elseif ($expiry === 'identity-session') {
    $result = $sessions->revokeAllByUser($key);
} elseif ($expiry === 'passkeys') {
    $result = passkeyWorker($passkeys, $window, $index);
} elseif ($expiry === 'mfa') {
    $result = mfaWorker($mfa, $window, $key[$index]);
} elseif ($expiry === 'otp') {
    $result = $window === 'consume' ? $otps->consume($key) : $otps->recordAttempt($key);
} elseif ($expiry === 'request') {
    $request = $requests->take($key[$index]);
    $result = $request === null ? null : Udibo\OAuth2\Store\StoredAuthRequestRecord::fromRecord($request)->document()->expose();
} elseif ($expiry === 'challenge') {
    $row = $store->take($key);
    $result = $row === null ? null : ['expiresAt' => $row->expiresAt->format(DATE_ATOM)] + (array) $row;
} else {
    $result = $expiry === null
        ? $store->increment($key, $window, $now)->count
        : $store->spend($key, new DateTimeImmutable($expiry));
}
echo json_encode($result, JSON_THROW_ON_ERROR) . "\n";

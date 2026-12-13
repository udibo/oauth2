<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\PdoWindowStore;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';

[$dsn, $key, $expiry, $window, $now] = json_decode(fgets(STDIN), flags: JSON_THROW_ON_ERROR);
$pdo = new PDO($dsn, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
$clock = new ManualClock(new DateTimeImmutable('@123'));
$store = $expiry === 'challenge' ? new Udibo\OAuth2\Store\PdoPasskeyChallengeStore($pdo, $clock) : new PdoWindowStore($pdo, $clock);
echo "ready\n";
if (fgets(STDIN) !== "go\n") {
    throw new RuntimeException('Barrier closed');
}
if ($expiry === 'challenge') {
    $row = $store->take($key);
    $result = $row === null ? null : ['expiresAt' => $row->expiresAt->format(DATE_ATOM)] + (array) $row;
} else {
    $result = $expiry === null
        ? $store->increment($key, $window, $now)->count
        : $store->spend($key, new DateTimeImmutable($expiry));
}
echo json_encode($result, JSON_THROW_ON_ERROR) . "\n";

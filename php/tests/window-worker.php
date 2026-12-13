<?php

declare(strict_types=1);

use Udibo\OAuth2\Store\PdoWindowStore;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';

[$dsn, $key, $expiry, $window, $now] = json_decode(fgets(STDIN), flags: JSON_THROW_ON_ERROR);
$pdo = new PDO($dsn, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
$store = new PdoWindowStore($pdo, new ManualClock(new DateTimeImmutable('@123')));
echo "ready\n";
if (fgets(STDIN) !== "go\n") {
    throw new RuntimeException('Barrier closed');
}
$result = $expiry === null
    ? $store->increment($key, $window, $now)->count
    : $store->spend($key, new DateTimeImmutable($expiry));
echo json_encode($result, JSON_THROW_ON_ERROR) . "\n";

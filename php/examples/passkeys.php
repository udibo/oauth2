<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{DefaultRateLimiter,PasskeyRelyingParty,PasskeyService,PasskeyUser};
use Udibo\OAuth2\Store\{MemoryPasskeyStore,MemoryPasskeyChallengeStore,MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable());
$limits = new DefaultRateLimiter(new MemoryRateLimitStore());
$keys = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, rateLimiter: $limits);
$rp = new PasskeyRelyingParty('app.example', 'Reports', ['https://app.example']);
if (!$limits->check('registration:42')->allowed) {
    throw new RuntimeException('Try again later');
}
$start = $keys->startRegistration($rp, new PasskeyUser('42', 'alice'));
assert(isset($start->options['challenge']));

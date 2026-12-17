<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{DefaultRateLimiter,MfaService};
use Udibo\OAuth2\Store\{MemoryMfaStore,MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable());
$mfa = new MfaService(new MemoryMfaStore(), $clock, new DefaultRateLimiter(new MemoryRateLimitStore()));
$start = $mfa->startEnrollment('42', 'Reports', 'alice');
assert(!$mfa->isEnrolled('42'));
assert($start->otpauthUri->expose() !== '');

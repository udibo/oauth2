<?php

declare(strict_types=1);

use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Crypto\VerificationKey;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';

$input = json_decode(stream_get_contents(STDIN), flags: JSON_THROW_ON_ERROR);
$clock = new ManualClock(new DateTimeImmutable('@' . $input->now));
$key = new VerificationKey($input->public, $input->public->alg);
if (json_encode($key->verify(new Secret($input->token), $clock)) !== json_encode($input->claims)) {
    throw new RuntimeException('PHP rejected TypeScript signature');
}
echo (new SigningKey($input->private))->sign($input->claims)->expose();

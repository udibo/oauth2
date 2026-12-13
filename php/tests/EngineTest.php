<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/SeededEngine.php';

final class EngineTest extends TestCase
{
    public function testRandomizerResumeWithPartialBlock(): void
    {
        $state = json_decode('{"seed":{"random":{"seed":"example"}},"remaining":"","counter":0}');
        $first = new Random\Randomizer(new SeededEngine($state));
        $prefix = $first->getBytes(11);
        $copy = json_decode(json_encode($state, JSON_THROW_ON_ERROR));
        $second = new Random\Randomizer(new SeededEngine($copy));
        $expected = hash_hmac('sha256', pack('J', 0), 'example', true) . hash_hmac('sha256', pack('J', 1), 'example', true);
        self::assertSame($expected, $prefix . $second->getBytes(53));
    }
}

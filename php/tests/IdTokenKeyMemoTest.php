<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Client\IdTokenKeyMemo;

final class IdTokenKeyMemoTest extends TestCase
{
    public function testHoldsAtMostThirtyTwoIssuersAndEvictsTheOldest(): void
    {
        $memo = new IdTokenKeyMemo();
        for ($i = 0; $i < 33; ++$i) {
            $memo->set("issuer-$i", "keys-$i");
        }
        self::assertNull($memo->get('issuer-0'));
        self::assertSame('keys-1', $memo->get('issuer-1'));
        self::assertSame('keys-32', $memo->get('issuer-32'));
    }

    public function testRewritingASlotMovesItToTheNewestPosition(): void
    {
        $memo = new IdTokenKeyMemo();
        for ($i = 0; $i < 32; ++$i) {
            $memo->set("issuer-$i", "keys-$i");
        }
        $memo->set('issuer-0', 'fresh');
        $memo->set('issuer-32', 'keys-32');
        self::assertSame('fresh', $memo->get('issuer-0'));
        self::assertNull($memo->get('issuer-1'));
    }
}

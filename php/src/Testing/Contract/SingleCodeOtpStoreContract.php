<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Email code store in which resending replaces the previous code even if delivery fails.
 * @phpstan-require-extends TestCase
 */
trait SingleCodeOtpStoreContract
{
    use EmailCodeCases;

    /** [contract:otp-store/create-findactive/replaces-pairs-active-code] */
    public function testResendReplacesCode(): void
    {
        $this->separateCodes();
        $new = $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        self::assertSame($new->id, $this->latestCode()?->id);
        self::assertTrue($this->otps()->consume($new->id));
        self::assertNull($this->latestCode());
        $this->unrelatedCodesSurvive();
    }
    /** [contract:otp-store/create-findactive/store-keeping-code-per-pair] */
    public function testLastWriteWinsEvenWithEarlierCreation(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        $new = $this->delivery('00000000-0000-4000-8000-000000000001');
        self::assertSame($new->id, $this->latestCode()?->id);
    }
    /** [contract:otp-store/consume/store-keeping-code-per-pair] */
    public function testReplacedCodeCannotBeClaimed(): void
    {
        $old = $this->delivery('00000000-0000-4000-8000-000000000001');
        $new = $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        self::assertFalse($this->otps()->consume($old->id));
        self::assertSame($new->id, $this->latestCode()?->id);
    }
    /** [contract:otp-store/invalidatebyid/store-keeping-code-per-pair] */
    public function testFailedResendLeavesNoCode(): void
    {
        [$service,$codes,$active] = $this->overlappingDeliveries();
        $service->invalidateCode($active->id);
        self::assertNull($this->latestCode());
        foreach ($codes as $id => $_) {
            self::assertFalse($this->otps()->consume($id));
        }
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Email code store that retains overlapping deliveries until one wins.
 * @phpstan-require-extends TestCase
 */
trait OtpStoreContract
{
    use EmailCodeCases;
    /** [contract:otp-store/create-findactive/returns-greatest-createdat-not-last] */
    public function testOtpGreatestTime(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        $this->delivery('00000000-0000-4000-8000-000000000001');
        self::assertSame('00000000-0000-4000-8000-000000000002', $this->latestCode()?->id);
    }
    /** [contract:otp-store/consume/leaves-code-newer-than-claimed] */
    public function testOtpKeepNewer(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        self::assertTrue($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
        self::assertSame('00000000-0000-4000-8000-000000000002', $this->latestCode()?->id);
    }
    /** [contract:otp-store/invalidatebyid/deactivates-only-named-record] */
    public function testOtpInvalidateNamed(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        $this->otps()->invalidateById('00000000-0000-4000-8000-000000000002');
        self::assertSame('00000000-0000-4000-8000-000000000001', $this->latestCode()?->id);
    }
}

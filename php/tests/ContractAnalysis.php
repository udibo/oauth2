<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, UserInterface};
use Udibo\OAuth2\Testing\Contract\{TokenReaderContract, DurableTokenStoreContract, ClientServiceContract, UserServiceContract, TokenPolicyContract, TokenGeneratorContract};

/**
 * Check reusable traits against their declared generic bounds in PHPStan.
 * @template C of ClientInterface
 * @template U of UserInterface
 */
abstract class ContractAnalysis extends TestCase
{
    /** @use Udibo\OAuth2\Testing\Contract\DpopAuthorizationCodeContract<C,U> */
    use Udibo\OAuth2\Testing\Contract\DpopAuthorizationCodeContract;
    use Udibo\OAuth2\Testing\Contract\AuthRequestStorageContract;
    use Udibo\OAuth2\Testing\Contract\DurableAuthRequestStorageContract;
    use Udibo\OAuth2\Testing\Contract\SessionStoreContract;
    /** @use Udibo\OAuth2\Testing\Contract\DurableCodeExchangeContract<C,U> */
    use Udibo\OAuth2\Testing\Contract\DurableCodeExchangeContract;
    /** @use Udibo\OAuth2\Testing\Contract\DurableDeviceCodeExchangeContract<C,U> */
    use Udibo\OAuth2\Testing\Contract\DurableDeviceCodeExchangeContract;
    use Udibo\OAuth2\Testing\Contract\LockoutStoreContract;
    use Udibo\OAuth2\Testing\Contract\OtpStoreContract;
    use Udibo\OAuth2\Testing\Contract\MfaStoreContract;
    use Udibo\OAuth2\Testing\Contract\PasskeyStoreContract;
    use Udibo\OAuth2\Testing\Contract\ListableSessionServiceContract;
    use Udibo\OAuth2\Testing\Contract\TokenFlowStoreContract;
    /** @use Udibo\OAuth2\Testing\Contract\IdentityUserStoreContract<Udibo\OAuth2\Identity\IdentityUser> */
    use Udibo\OAuth2\Testing\Contract\IdentityUserStoreContract;
    /** @use TokenReaderContract<C,U> */
    use TokenReaderContract;
    /** @use DurableTokenStoreContract<C,U> */
    use DurableTokenStoreContract;
    /** @use UserServiceContract<U> */
    use UserServiceContract;
    /** @use ClientServiceContract<C,U> */
    use ClientServiceContract;
    /** @use TokenPolicyContract<C,U> */
    use TokenPolicyContract;
    /** @use TokenGeneratorContract<C,U> */
    use TokenGeneratorContract;
}

abstract class IndependentCacheAnalysis extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\IndependentDiscoveryCacheContract;
}

abstract class CoalescingCacheAnalysis extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\CoalescingDiscoveryCacheContract;
}

abstract class SingleCodeAnalysis extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\SingleCodeOtpStoreContract;
    use Udibo\OAuth2\Testing\Contract\ScopedAuthRequestStorageContract;
}

abstract class GrantRaceAnalysis extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\GrantConcurrencyContract;
    use Udibo\OAuth2\Testing\Contract\TenantContract;
}

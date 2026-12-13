<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, UserInterface};
use Udibo\OAuth2\Testing\Contract\{TokenPolicyContract, TokenGeneratorContract};

/**
 * Check reusable traits against their declared generic bounds in PHPStan.
 * @template C of ClientInterface
 * @template U of UserInterface
 */
abstract class ContractAnalysis extends TestCase
{
    /** @use TokenPolicyContract<C,U> */
    use TokenPolicyContract;
    /** @use TokenGeneratorContract<C,U> */
    use TokenGeneratorContract;
}

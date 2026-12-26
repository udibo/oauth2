<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{AuthorizationCode, ClientInterface, Secret, UserInterface};
use Udibo\OAuth2\Store\AuthorizationCodeServiceInterface;

/**
 * Opt in to this contract for stores that preserve DPoP code bindings.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DpopAuthorizationCodeContract
{
    /** @return AuthorizationCodeServiceInterface<TClient,TUser> Handle to this test's codes. */
    abstract protected function codes(): AuthorizationCodeServiceInterface;

    /** @return TClient Registered client. */
    abstract protected function codeClient(): ClientInterface;

    /** @return TUser Registered resource owner. */
    abstract protected function codeUser(): UserInterface;

    /** Time observed by the code service. */
    abstract protected function codeNow(): \DateTimeImmutable;

    /** [contract:authorization-code-service/preserves-dpop-jkt-through-save] */
    public function testCodeDpopJkt(): void
    {
        $thumbprint = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs';
        $code = new AuthorizationCode(
            new Secret('grant'),
            $this->codeNow()->modify('+10 minutes'),
            $this->codeClient(),
            $this->codeUser(),
            dpopJkt: $thumbprint,
        );
        self::assertSame($thumbprint, $this->codes()->save($code)->dpopJkt);
        self::assertSame($thumbprint, $this->codes()->get('grant')?->dpopJkt);
    }
}

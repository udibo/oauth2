<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{Token, RefreshToken, ClientInterface, UserInterface};

/**
 * A committed exchange.
 * @template-covariant T of Token<ClientInterface,UserInterface>|RefreshToken<ClientInterface,UserInterface>
 */
final readonly class Exchanged
{
    /** @param T $token The issued credential. */
    public function __construct(
        /** Credential returned by the store after commit. */
        #[\SensitiveParameter]
        public Token|RefreshToken $token,
    ) {}
}

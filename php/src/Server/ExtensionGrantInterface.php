<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\{ClientInterface,ExtensionGrant,Scope,UserInterface};

/**
 * Application-defined grant. The server authenticates the client and saves the issued credential.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
interface ExtensionGrantInterface
{
    /** Return a grant identifier outside the registered built-in slots. */
    public function type(): ExtensionGrant;

    /** @return list<string> Additional parameters that must occur at most once. */
    public function singletonParameters(): array;

    /** Return the response token type URI, if applicable. */
    public function issuedTokenType(): ?string;

    /** Allow OpenID issuance when a user and openid scope are present. */
    public function issuesIdToken(): bool;

    /**
     * Validate the grant or throw an OAuth2Error. Null denotes client-only authorization.
     * @param TClient $client
     * @param list<array{string,string}> $fields Ordered form pairs excluding client_secret.
     * @return TUser|null
     */
    public function authorize(ClientInterface $client, #[\SensitiveParameter] array $fields, ?Scope $scope): ?UserInterface;
}

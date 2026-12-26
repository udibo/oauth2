<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{AuthorizationCode, ClientInterface, UserInterface};

/** @internal No application objects or redeemable credentials cross the persistence boundary. */
final readonly class StoredAuthorizationCode
{
    private const string TIME = 'Y-m-d\TH:i:s.uP';

    private function __construct(public string $hash, public string $payload, public \DateTimeImmutable $expiresAt) {}

    /** @param AuthorizationCode<ClientInterface,UserInterface> $record */
    public static function snapshot(#[\SensitiveParameter] AuthorizationCode $record): self
    {
        $client = $record->client->registration()->id;
        $user = $record->user->id();
        if ($record->code->expose() === '' || $user === '' || $user === $client) {
            throw new \InvalidArgumentException('Invalid authorization code binding');
        }
        StoredToken::checkActor($record->actor);
        $hash = hash('sha256', $record->code->expose());
        $context = $record->authenticationContext;
        return new self($hash, json_encode([
            'hash' => $hash,
            'client' => $client,
            'user' => $user,
            'expiry' => $record->expiresAt->format(self::TIME),
            'scope' => $record->scope === null ? null : (string) $record->scope,
            'redirectUri' => $record->redirectUri,
            'challenge' => $record->challenge,
            'challengeMethod' => $record->challengeMethod,
            'nonce' => $record->nonce,
            'resource' => $record->resource,
            'context' => $context === null ? null : [
                'authTime' => $context->authTime?->format(self::TIME),
                'acr' => $context->acr,
                'amr' => $context->amr,
            ],
            'actor' => $record->actor,
            // Omit absent bindings so legacy rows still pass the exact payload check.
            ...($record->dpopJkt === null ? [] : ['dpopJkt' => $record->dpopJkt]),
        ], JSON_THROW_ON_ERROR), $record->expiresAt);
    }
}

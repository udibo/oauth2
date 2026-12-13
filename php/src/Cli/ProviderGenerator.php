<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AccessTokenFormat,AccessTokenRequest,ClientInterface,RefreshTokenRequest,Secret,TokenGeneratorInterface,UserInterface};
use Udibo\OAuth2\Server\JwtTokenGenerator;

/**
 * @internal Select the configured resource audience for this client.
 * @implements TokenGeneratorInterface<ClientInterface,UserInterface>
 */
final readonly class ProviderGenerator implements TokenGeneratorInterface
{
    /** @var array<string,JwtTokenGenerator> */
    private array $generators;
    public function __construct(string $issuer, ProviderConfig $config, ClockInterface $clock)
    {
        $generators = [];
        foreach ($config->clients as [$client,,,$audience]) {
            $generators[$client->id] = new JwtTokenGenerator($issuer, $audience ?? $client->id, $config->keys, $clock, AccessTokenFormat::Opaque);
        }
        $this->generators = $generators;
    }
    public function generateAccessToken(AccessTokenRequest $request): Secret
    {
        return $this->generators[$request->client->registration()->id]->generateAccessToken($request);
    }
    public function generateRefreshToken(RefreshTokenRequest $request): Secret
    {
        return $this->generators[$request->client->registration()->id]->generateRefreshToken($request);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ActorClaim, AuthenticationContext, ClientInterface, RefreshToken, Scope, Token, TokenConfirmation, UserInterface};

/** @internal A credential-free snapshot. Only digests and stable application IDs cross the storage boundary. */
final readonly class StoredToken
{
    private const string TIME = 'Y-m-d\TH:i:s.uP';

    private function __construct(
        public string $accessHash,
        public ?string $refreshHash,
        public string $clientId,
        public ?string $userId,
        public ?\DateTimeImmutable $accessExpiry,
        public ?\DateTimeImmutable $refreshExpiry,
        public ?string $familyId,
        public ?\DateTimeImmutable $familyCreatedAt,
        public ?Scope $scope,
        public ?string $resource,
        public ?AuthenticationContext $context,
        public ?ActorClaim $actor,
        public ?string $exchangedFrom,
        public ?TokenConfirmation $confirmation,
        public ?string $codeHash,
        public ?string $verifierHash,
        public ?string $delegation,
        public ?Scope $refreshScope,
    ) {}

    /** @param Token<ClientInterface,UserInterface>|RefreshToken<ClientInterface,UserInterface> $input */
    public static function snapshot(#[\SensitiveParameter] Token|RefreshToken $input, ?string $presentedCodeHash = null): self
    {
        $pair = $input instanceof RefreshToken ? $input : null;
        $token = $input instanceof RefreshToken ? $input->token : $input;
        if ($token->accessToken->expose() === '' || $pair?->refreshToken->expose() === '' || $pair?->familyId === ''
            || ($presentedCodeHash === null && $token->code?->expose() === '') || $token->user?->id() === '' || $token->user?->id() === $token->client->registration()->id) {
            throw new \InvalidArgumentException('Invalid token binding or empty credential');
        }
        self::checkActor($token->actor);
        return new self(
            hash('sha256', $token->accessToken->expose()),
            $pair === null ? null : hash('sha256', $pair->refreshToken->expose()),
            $token->client->registration()->id,
            $token->user?->id(),
            $token->accessTokenExpiresAt,
            $pair?->refreshTokenExpiresAt,
            $pair?->familyId,
            $pair?->familyCreatedAt,
            $token->scope,
            $token->resource,
            $token->authenticationContext,
            $token->actor,
            $token->exchangedFrom,
            $token->confirmation,
            $presentedCodeHash ?? ($token->code === null ? null : hash('sha256', $token->code->expose())),
            $token->codeVerifierHash,
            $token->claims !== null && property_exists($token->claims, 'may_act')
                ? json_encode($token->claims->may_act, JSON_THROW_ON_ERROR) : null,
            $pair?->refreshScope,
        );
    }

    public static function checkActor(?ActorClaim $chain): void
    {
        $depth = 0;
        for ($actor = $chain; $actor !== null; $actor = $actor->act) {
            if (++$depth > 8) {
                throw new \InvalidArgumentException('Actor chain exceeds eight entries');
            }
        }
    }

    public function linkFamily(self $successor): ?self
    {
        if ($this->familyId !== null || $successor->familyId === null) {
            return null;
        }
        $fields = (array) $this;
        $fields['familyId'] = $successor->familyId;
        $fields['familyCreatedAt'] = $successor->familyCreatedAt;
        return new self(...$fields);
    }

    public function encode(): string
    {
        $record = (array) $this;
        if ($this->refreshScope === null) {
            unset($record['refreshScope']);
        } else {
            $record['refreshScope'] = (string) $this->refreshScope;
        }
        if ($this->delegation === null) {
            unset($record['delegation']);
        }
        foreach (['accessExpiry', 'refreshExpiry', 'familyCreatedAt'] as $field) {
            $record[$field] = $this->{$field}?->format(self::TIME);
        }
        $record['scope'] = $this->scope === null ? null : (string) $this->scope;
        $record['confirmation'] = $this->confirmation?->jkt;
        if ($this->context !== null) {
            $record['context'] = [
                'authTime' => $this->context->authTime?->format(self::TIME),
                'acr' => $this->context->acr, 'amr' => $this->context->amr,
            ];
        }
        return json_encode($record, JSON_THROW_ON_ERROR);
    }

    public static function decode(string $payload): self
    {
        $data = json_decode($payload, depth: 32, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass) {
            throw new \UnexpectedValueException('Malformed stored token');
        }
        $scope = self::text($data, 'scope');
        $refreshScope = self::text($data, 'refreshScope');
        $jkt = self::text($data, 'confirmation');
        $token = new self(
            self::required($data, 'accessHash'),
            self::text($data, 'refreshHash'),
            self::required($data, 'clientId'),
            self::text($data, 'userId'),
            self::time(self::text($data, 'accessExpiry')),
            self::time(self::text($data, 'refreshExpiry')),
            self::text($data, 'familyId'),
            self::time(self::text($data, 'familyCreatedAt')),
            $scope === null ? null : new Scope($scope),
            self::text($data, 'resource'),
            self::context($data->context ?? null),
            self::actor($data->actor ?? null),
            self::text($data, 'exchangedFrom'),
            $jkt === null ? null : new TokenConfirmation($jkt),
            self::text($data, 'codeHash'),
            self::text($data, 'verifierHash'),
            self::text($data, 'delegation'),
            $refreshScope === null ? null : new Scope($refreshScope),
        );
        // Only our own lossless encoding is a stored token. A missing binding must never silently become null.
        if ($token->encode() !== $payload) {
            throw new \UnexpectedValueException('Incomplete or malformed stored token');
        }
        return $token;
    }

    public static function text(\stdClass $record, string $field): ?string
    {
        $value = $record->{$field} ?? null;
        if ($value !== null && !is_string($value)) {
            throw new \UnexpectedValueException('Invalid stored field');
        }
        return $value;
    }

    public static function required(\stdClass $record, string $field): string
    {
        return self::text($record, $field) ?? throw new \UnexpectedValueException('Missing token field');
    }

    public static function time(?string $wire): ?\DateTimeImmutable
    {
        if ($wire === null) {
            return null;
        }
        $time = \DateTimeImmutable::createFromFormat(self::TIME, $wire);
        if ($time === false || $time->format(self::TIME) !== $wire) {
            throw new \UnexpectedValueException('Malformed token time');
        }
        return $time;
    }

    public static function context(mixed $record): ?AuthenticationContext
    {
        if (!$record instanceof \stdClass) {
            return null;
        }
        $methods = $record->amr ?? null;
        $list = null;
        if (is_array($methods)) {
            $list = [];
            foreach ($methods as $method) {
                if (!is_string($method)) {
                    throw new \UnexpectedValueException('Malformed authentication methods');
                }
                $list[] = $method;
            }
        }
        return new AuthenticationContext(self::time(self::text($record, 'authTime')), self::text($record, 'acr'), $list);
    }

    public static function actor(mixed $record): ?ActorClaim
    {
        return $record instanceof \stdClass
            ? new ActorClaim(self::required($record, 'sub'), self::required($record, 'clientId'), self::actor($record->act ?? null))
            : null;
    }
}

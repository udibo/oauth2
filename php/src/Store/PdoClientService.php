<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{AccessTokenFormat, ClientInterface, ClientRegistration, GrantType, Secret, SigningAlgorithm, UserInterface};

/**
 * Database client registrations with separate public and confidential records.
 * Install schema/principals.sql. Use the same directory for users and clients.
 * @template TUser of UserInterface
 * @implements ClientServiceInterface<ClientRegistration,TUser>
 */
final readonly class PdoClientService implements ClientServiceInterface
{
    /** @param UserServiceInterface<TUser> $users Directory for owner lookups. */
    public function __construct(private \PDO $connection, private UserServiceInterface $users)
    {
        Database::driver($connection, 'udibo_principals');
    }

    /** Register an immutable client. Use a high-entropy secret for confidential registrations. */
    public function add(ClientRegistration $client, #[\SensitiveParameter] ?Secret $secret = null, ?string $ownerUserId = null): void
    {
        if ($ownerUserId === '') {
            throw new \InvalidArgumentException('Invalid owner identifier');
        }
        Database::check($this->connection);
        $record = (array) $client;
        $record['grants'] = array_column($client->grants, 'value');
        $record['owner'] = $ownerUserId;
        $digest = ClientCredential::digest($secret);
        $sql = 'INSERT INTO udibo_principals (slot,kind,credential,payload) VALUES (?,?,?,?)';
        $insert = $this->connection->prepare($sql);
        $insert->execute([hash('sha256', $client->id), $digest === null ? 'p' : 'c', $digest, json_encode($record, JSON_THROW_ON_ERROR)]);
        if ($insert->rowCount() !== 1) {
            throw new \RuntimeException('Client registration failed');
        }
    }

    /** Look up a client without authenticating it. */
    public function get(string $id): ?ClientRegistration
    {
        return $this->lookup($id)[0] ?? null;
    }

    /** Return the client only after matching its registered authentication mode. */
    public function getAuthenticated(string $id, #[\SensitiveParameter] ?string $secret = null): ?ClientRegistration
    {
        if ($secret === Secret::PLACEHOLDER) {
            return null;
        }
        return $this->lookup($id, true, $secret)[0] ?? null;
    }

    /** Resolve a registered owner by subject. */
    public function getUser(ClientInterface $client): ?UserInterface
    {
        $owner = $this->lookup($client->registration()->id)[1] ?? null;
        return $owner === null ? null : $this->users->get($owner);
    }

    /** @return array{ClientRegistration,?string}|null */
    private function lookup(string $id, bool $authenticate = false, #[\SensitiveParameter] ?string $secret = null): ?array
    {
        Database::check($this->connection);
        $query = $this->connection->prepare("SELECT kind,credential,payload FROM udibo_principals WHERE slot = ? AND kind IN ('c','p')");
        $query->execute([hash('sha256', $id)]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if (!is_array($row)) {
            return null;
        }
        [$kind, $digest, $payload] = $row;
        if (($digest !== null && !is_string($digest)) || !is_string($payload) || !in_array($kind, ['c', 'p'], true)
            || ($kind === 'c' ? $digest === null || strlen($digest) !== 64 : $digest !== null)) {
            throw new \UnexpectedValueException('Invalid client authentication mode');
        }
        if ($authenticate && !ClientCredential::accepts($digest, $secret)) {
            return null;
        }
        $record = json_decode($payload, flags: JSON_THROW_ON_ERROR);
        if (!$record instanceof \stdClass || ($record->id ?? null) !== $id || !is_array($record->grants ?? null)
            || !array_is_list($record->grants) || !is_array($record->redirectUris ?? null) || !is_array($record->postLogoutRedirectUris ?? null)
            || !is_bool($record->dpopBoundAccessTokens ?? null) || !property_exists($record, 'owner')
            || $record->owner === '' || ($record->owner !== null && !is_string($record->owner))) {
            throw new \UnexpectedValueException('Malformed client registration');
        }
        $grants = [];
        foreach ($record->grants as $grant) {
            if (!is_string($grant)) {
                throw new \UnexpectedValueException('Malformed grant');
            }
            $grants[] = GrantType::parse($grant);
        }
        $client = new ClientRegistration(
            $id,
            $grants,
            self::uris($record->redirectUris),
            self::uris($record->postLogoutRedirectUris),
            $record->dpopBoundAccessTokens,
            self::algorithm($record, 'idTokenSignedResponseAlg'),
            self::algorithm($record, 'accessTokenSignedResponseAlg'),
            self::format($record),
        );
        return [$client, $record->owner];
    }

    /**
     * @param array<array-key,mixed> $values
     * @return list<string>
     */
    private static function uris(array $values): array
    {
        $uris = [];
        foreach ($values as $value) {
            if (!is_string($value)) {
                throw new \UnexpectedValueException('Invalid URI');
            }
            $uris[] = $value;
        }
        return $uris;
    }

    private static function algorithm(\stdClass $record, string $field): ?SigningAlgorithm
    {
        $value = self::optional($record, $field);
        return $value === null ? null : SigningAlgorithm::from($value);
    }

    private static function format(\stdClass $record): ?AccessTokenFormat
    {
        $value = self::optional($record, 'accessTokenFormat');
        return $value === null ? null : AccessTokenFormat::from($value);
    }

    private static function optional(\stdClass $record, string $field): ?string
    {
        if (!property_exists($record, $field) || ($record->{$field} !== null && !is_string($record->{$field}))) {
            throw new \UnexpectedValueException('Invalid registration preference');
        }
        return $record->{$field};
    }
}

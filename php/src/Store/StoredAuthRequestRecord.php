<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{Absent, AuthRequestRecord, Secret};

/** Explicit plaintext JSON boundary for trusted storage adapters. Encrypt before persisting. */
final readonly class StoredAuthRequestRecord
{
    /** Wrap a stored JSON document without exposing it to diagnostic output. */
    public function __construct(#[\SensitiveParameter] private Secret $document) {}

    /** Encode the record, retaining explicit null for a request made without max_age. */
    public static function fromRecord(#[\SensitiveParameter] AuthRequestRecord $record): self
    {
        $data = [
            'codeVerifier' => $record->codeVerifier->expose(),
            'createdAt' => $record->createdAt->format('Y-m-d\TH:i:s.uP'),
            'returnTo' => $record->returnTo,
            'scope' => $record->scope,
            'scopeForwarded' => $record->scopeForwarded,
            'replacesSession' => $record->replacesSession?->expose(),
        ];
        if ($record->maxAge !== Absent::Value) {
            $data['maxAge'] = $record->maxAge;
        }
        return new self(new Secret(json_encode($data, JSON_THROW_ON_ERROR)));
    }

    /** Return the sensitive document for an explicit storage operation. */
    public function document(): Secret
    {
        return $this->document;
    }

    /** Restore typed fields and reject malformed storage before using the verifier. */
    public function restore(): AuthRequestRecord
    {
        $data = json_decode($this->document->expose(), depth: 4, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || !is_string($data->codeVerifier ?? null)
            || !is_string($data->createdAt ?? null)) {
            throw new \UnexpectedValueException('Malformed sign-in record');
        }
        $age = property_exists($data, 'maxAge') ? $data->maxAge : Absent::Value;
        $forwarded = $data->scopeForwarded ?? true;
        if (($age !== null && $age !== Absent::Value && !is_int($age)) || !is_bool($forwarded)) {
            throw new \UnexpectedValueException('Invalid callback checks');
        }
        $session = self::text($data, 'replacesSession');
        $time = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.uP', $data->createdAt);
        if ($time === false || $time->format('Y-m-d\TH:i:s.uP') !== $data->createdAt) {
            throw new \UnexpectedValueException('Invalid sign-in time');
        }
        return new AuthRequestRecord(
            new Secret($data->codeVerifier),
            $time,
            self::text($data, 'returnTo'),
            self::text($data, 'scope'),
            $age,
            $forwarded,
            $session === null ? null : new Secret($session),
        );
    }

    private static function text(#[\SensitiveParameter] \stdClass $data, string $key): ?string
    {
        $value = $data->{$key} ?? null;
        if ($value !== null && !is_string($value)) {
            throw new \UnexpectedValueException('Invalid sign-in field');
        }
        return $value;
    }
}

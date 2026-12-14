<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Explicit storage representation for a session or an encrypted cookie. */
final readonly class StoredExternalAuthTransient
{
    /** Wrap the decrypted JSON without revealing it in diagnostics. */
    public function __construct(#[\SensitiveParameter] private Secret $document) {}
    /** Serialize only into trusted storage. Seal the result before sending it to a browser. */
    public static function fromTransient(#[\SensitiveParameter] ExternalAuthTransient $transient): self
    {
        return new self(new Secret(json_encode(array_filter(['state' => $transient->state->expose(),'provider' => $transient->provider,'redirectUri' => $transient->redirectUri,'createdAt' => $transient->createdAt->format('Y-m-d\TH:i:s.uP'),'codeVerifier' => $transient->codeVerifier?->expose(),'nonce' => $transient->nonce?->expose()], static fn($v) => $v !== null), JSON_THROW_ON_ERROR)));
    }
    /** Sensitive JSON for the storage adapter. */
    public function document(): Secret
    {
        return $this->document;
    }
    /** Restore the server-side values, refusing invalid stored types or times. */
    public function restore(): ExternalAuthTransient
    {
        $data = json_decode($this->document->expose(), depth: 4, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass) {
            throw new \UnexpectedValueException('Expected sign-in record');
        }
        foreach (['state','provider','redirectUri','createdAt','codeVerifier','nonce'] as $name) {
            if (($name === 'codeVerifier' || $name === 'nonce') && !property_exists($data, $name)) {
                continue;
            }
            if (!is_string($data->$name ?? null) || $data->$name === '') {
                throw new \UnexpectedValueException('Invalid sign-in record');
            }
        }
        /** @var \stdClass&object{state:string,provider:string,redirectUri:string,createdAt:string,codeVerifier?:string,nonce?:string} $data */
        $time = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.uP', $data->createdAt);
        if ($time === false || $time->format('Y-m-d\TH:i:s.uP') !== $data->createdAt) {
            throw new \UnexpectedValueException('Invalid sign-in time');
        }
        return new ExternalAuthTransient(new Secret($data->state), $data->provider, $data->redirectUri, $time, isset($data->codeVerifier) ? new Secret($data->codeVerifier) : null, isset($data->nonce) ? new Secret($data->nonce) : null);
    }
}

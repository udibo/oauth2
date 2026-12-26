<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\ServerRequestInterface;
use Udibo\OAuth2\{ErrorCode,OAuth2Error,Text};

/** @internal Read protocol fields without PHP query normalization or associative JSON decoding. */
final class Parameters
{
    /** @return array<array-key,string> */
    public static function read(#[\SensitiveParameter] ServerRequestInterface $request, int $limit, bool $authorization = false): array
    {
        return self::form($request, $limit, $authorization, false)[0];
    }

    /** @return array{array<array-key,string>,list<array{string,string}>} */
    public static function form(#[\SensitiveParameter] ServerRequestInterface $request, int $limit, bool $authorization, bool $token, bool $collectResources = false, bool $bindCode = false): array
    {
        $pairs = [];
        $parts = $authorization ? [$request->getUri()->getQuery()] : [];
        if ($request->getMethod() === 'POST') {
            if (strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'), 2)[0])) !== 'application/x-www-form-urlencoded') {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $stream = $request->getBody();
            if ($stream->isSeekable()) {
                $stream->rewind();
            }
            $body = '';
            while (true) {
                $chunk = $stream->read(8192);
                if ($chunk === '') {
                    if (!$stream->eof()) {
                        throw new OAuth2Error(ErrorCode::InvalidRequest);
                    }
                    break;
                }
                $body .= $chunk;
                if (strlen($body) > $limit) {
                    throw new BodyTooLarge();
                }
            }
            $parts[] = $body;
        }
        $fields = [];
        foreach ($parts as $part) {
            foreach (Text::form($part) as [$name,$value]) {
                if ($collectResources && $name === 'resource') {
                    $pairs[] = [$name,$value];
                    continue;
                }
                if ($token && $name !== 'client_secret') {
                    $pairs[] = [$name,$value];
                }
                // Defer the refusal until after redirect validation. An empty thumbprint is invalid.
                if ($bindCode && $name === 'dpop_jkt' && isset($fields[$name])) {
                    $fields[$name] = '';
                    continue;
                }
                if (isset($fields[$name]) && (!$token || in_array($name, ['grant_type','client_id','client_secret','scope'], true))) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                }
                $fields[$name] ??= $value;
            }
        }
        return [$fields,$pairs];
    }

    /** Require canonical unpadded base64url for a SHA-256 JWK thumbprint. */
    public static function checkDpopJkt(?string $thumbprint): void
    {
        if ($thumbprint !== null && preg_match('/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/D', $thumbprint) !== 1) {
            throw new OAuth2Error(ErrorCode::InvalidRequest, 'invalid dpop_jkt');
        }
    }

    /** @param array<array-key,string> $fields */
    public static function required(#[\SensitiveParameter] array $fields, string $name): string
    {
        $value = $fields[$name] ?? '';
        return $value !== '' ? $value : throw new OAuth2Error(ErrorCode::InvalidRequest);
    }
}

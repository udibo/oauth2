<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Exhaustive SQL column names. No caller-supplied identifiers. */
enum TokenIndex: string
{
    case Access = 'access_hash';
    case Refresh = 'refresh_hash';
    case Family = 'family_key';
    case User = 'user_key';
    case Code = 'code_hash';

    public function key(StoredToken $token): ?string
    {
        return match ($this) {
            self::Access => $token->accessHash,
            self::Refresh => $token->refreshHash,
            self::Family => $token->familyId === null ? null : hash('sha256', $token->familyId),
            self::User => $token->userId === null ? null : hash('sha256', $token->userId),
            self::Code => $token->codeHash,
        };
    }
}

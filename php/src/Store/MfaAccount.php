<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal Transaction-local MFA state. */
final class MfaAccount
{
    public ?MfaTotpRecord $record = null;
    /** @var list<Secret> */
    public array $hashes = [];
}

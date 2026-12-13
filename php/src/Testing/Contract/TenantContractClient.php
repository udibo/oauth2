<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use Udibo\OAuth2\Secret;

/** Application credentials issued by a tenant contract fixture. */
final readonly class TenantContractClient
{
    /** Supply a secret only for a confidential client. */
    public function __construct(
        /** Registered application ID. */
        public string $id,
        /** Issued client secret. */
        #[\SensitiveParameter]
        public ?Secret $secret = null,
    ) {}
}

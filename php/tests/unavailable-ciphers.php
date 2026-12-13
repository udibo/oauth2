<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

// Loaded in a separate process only, to simulate a restricted OpenSSL provider.
function openssl_get_cipher_methods(): array
{
    return [];
}

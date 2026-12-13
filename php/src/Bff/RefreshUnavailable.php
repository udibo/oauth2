<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** The issuer could not refresh the session. Keep its cookie for a retry. */
final class RefreshUnavailable extends \RuntimeException {}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** Sign-in is required because this session ended before a refresh could start. */
final class SessionUnavailable extends \RuntimeException {}

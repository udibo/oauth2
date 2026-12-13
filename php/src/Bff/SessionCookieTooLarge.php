<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** The sealed record exceeds the browser cookie budget even after dropping optional data. */
final class SessionCookieTooLarge extends \LengthException {}

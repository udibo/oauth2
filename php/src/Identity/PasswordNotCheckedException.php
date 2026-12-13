<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** The resolver or verifier could not check a password. Do not record a wrong password. */
final class PasswordNotCheckedException extends \RuntimeException {}

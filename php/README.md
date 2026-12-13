# Udibo OAuth2 for PHP

This port is unreleased. Follow [the PHP tracker](https://github.com/udibo/oauth2/issues/664)
for implementation and conformance status. The planned Composer package is
`udibo/oauth2` for 64-bit PHP 8.3 and later.

See the [documentation index](docs/index.md) and [PHP decisions](PORTING.md).

## Checking a resource scope

Use exact set containment for the default policy. A missing scope grants no
permissions.

```php
<?php
use Udibo\OAuth2\Scope;

$required = new Scope('posts:read');
$granted = new Scope('profile posts:read');
assert($required->satisfiedBy($granted));
assert(!$required->satisfiedBy(null));
```

The example runs against the development checkout. It assumes the application
has already verified the access token. A parsed scope alone cannot authenticate
a request.

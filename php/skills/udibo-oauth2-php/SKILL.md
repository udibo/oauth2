---
name: udibo-oauth2-php
description: Use Udibo OAuth2 protocol values safely in PHP applications.
metadata:
  version: "0.3.1"
---

This skill targets `udibo/oauth2:0.3.1` on Packagist. Follow the
[installation guide](../../README.md) with 64-bit PHP 8.3 or later,
OpenSSL, Sodium, Filter and mbstring. For ML-DSA, use PHP 8.4 or later with
OpenSSL 3.5 or later and a provider that supports the chosen algorithm.

Preserve repeated fields with Text::form(), check scopes
by containment and keep credentials in Secret until a trusted wire boundary.

## Choose the entry point

- [Protect an API](../../docs/guides/protect-an-api.md) using ResourceServer
  as PSR-15 middleware. Use the verified context to check permissions.
- [Sign in](../../docs/guides/add-sign-in.md) with DirectClient or Bff.
  Keep the callback target intact and bind pending state to the browser.
- [Issue tokens](../../docs/guides/host-an-authorization-server.md) with
  explicit grants. Persist one-time state and throttles across workers.
- [Use Udibo](../../docs/guides/use-udibo.md) for hosted identity. Verify
  permission responses before acting on protected resources.

## Verify the integration

Run the [application fixtures](../../docs/guides/testing.md) and the
contract kit for custom stores. Test denial paths and token expiry with
ManualClock. Use independent connections for persistence tests.
In a source checkout run the Composer install step and execute
`php -d zend.assertions=1 scripts/docs.php` from the PHP directory.

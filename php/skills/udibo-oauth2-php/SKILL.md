---
name: udibo-oauth2-php
description: Use Udibo OAuth2 protocol values safely in PHP applications.
metadata:
  version: "0.11.0"
---

This skill targets `udibo/oauth2:0.11.0` on Packagist. Follow the
[installation guide](../../README.md) with 64-bit PHP 8.3 or later,
OpenSSL, Sodium, Filter and mbstring. For ML-DSA, use PHP 8.4 or later with
OpenSSL 3.5 or later and a provider that supports the chosen algorithm.

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

Use Text::form() for repeated fields and Secret for credentials.

- [Protect an API](../../docs/guides/protect-an-api.md) with ResourceServer
  PSR-15 middleware. Check scope containment and record permissions.
- [Sign in](../../docs/guides/add-sign-in.md) with DirectClient or Bff.
  Preserve the callback and bind one-time state to the browser.
- [Issue tokens](../../docs/guides/host-an-authorization-server.md) with explicit
  grants. Persist state and throttles across workers. Give a confidential
  worker only `GrantType::ClientCredentials`. Call its DirectClient's
  `getClientCredentialsToken(new Scope('read'))`.
- [Hosted access](../../docs/guides/use-udibo.md) requires verified permissions.

Test locally with [MemoryAuthorizationServer](../../docs/guides/testing.md),
its transport and a PSR-17 factory. Use ManualClock for expiry.
Check 401, 403, bad secrets and callback replay. Run store contracts
with independent connections. In a checkout run
`php -d zend.assertions=1 scripts/docs.php` after Composer install.

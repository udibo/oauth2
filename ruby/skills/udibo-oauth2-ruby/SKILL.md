---
name: udibo-oauth2-ruby
description: Protect an API, add sign-in, test an application or implement a Ruby OAuth2 service.
version: 0.11.0
---

This source tree targets `udibo-oauth2` version `0.11.0`. Read the
[Ruby overview](../../README.md), [stability policy](../../docs/stability.md)
and [export map](../../EXPORTS.md) before using a feature.

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

1. [Protect routes](../../docs/guides/protect-an-api.md) by scope and record
   ownership. Preserve challenges and repeated fields. Check 401 and 403.
2. [BFF](../../docs/guides/add-sign-in.md) sessions need a configured origin,
   isolated server-side state and `X-CSRF: 1` even on session GET and proxy
   reads. Test missing headers and callback replay.
3. Test [hosted permissions](../../docs/guides/use-udibo.md) with FakeTenant.
4. Use [atomic services](../../docs/guides/host-an-authorization-server.md)
   and [store contracts](../../docs/guides/testing.md). Test locally with
   `udibo-oauth2-testing` and `MemoryAuthorizationServer`.
5. For a separate worker POST form fields `grant_type=client_credentials`
   and `scope` to the token endpoint. Set Authorization to
   `Udibo::OAuth2::Basic.encode(id, secret)` with a `Secret`. Test a bad secret.

Use string keys, inject a clock and keep credentials in Secret until
a trusted boundary. Never log secrets, requests or upstream bodies.
Run [Ruby checks](../../AGENTS.md).

---
name: udibo-oauth2-ruby
description: Protect an API, add sign-in, test an application or implement a Ruby OAuth2 service.
version: 0.1.1
---

This source tree targets `udibo-oauth2` version `0.1.1`. Read the
[Ruby overview](../../README.md), [stability policy](../../docs/stability.md)
and [export map](../../EXPORTS.md) before using a feature.

1. For an API, start with [resource protection](../../docs/guides/protect-an-api.md).
   Require a scope and verify access to the record. Preserve authentication
   challenges and repeated response fields.
2. For browser sign-in, start with [the BFF](../../docs/guides/add-sign-in.md).
   Keep each session isolated, store pending state on the server and send the
   CSRF header on every proxied method. Use a configured public origin.
3. For hosted accounts, use [Udibo](../../docs/guides/use-udibo.md).
   Exercise permission changes with FakeTenant only in tests.
4. For a first-party issuer, wire [the server](../../docs/guides/host-an-authorization-server.md)
   to the application's atomic services. Verify a new store with the
   [contract kit](../../docs/guides/testing.md).

Keep wire keys as strings. Wrap credentials in Secret and expose them only
at a trusted protocol or persistence boundary. Do not log requests, codes,
tokens, passwords, private keys or upstream response bodies. Inject a clock
into time-dependent services. Run the [Ruby checks](../../AGENTS.md).

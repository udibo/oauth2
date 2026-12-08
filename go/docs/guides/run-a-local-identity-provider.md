# Run a local identity provider

`udibo-oauth2 idp dev` runs a real OAuth 2.0 and OpenID Connect provider on a port of your machine, seeded from a JSON file. It is the module's own authorization server over in-memory stores, with a sign-in page, an optional consent screen, logout and a test control API. Point your app at it to sign in without an account anywhere, a shared development tenant or a network round trip.

> **Development and CI only.** State is lost on exit, seeded passwords are plain text, and the `/__admin/` endpoints mint tokens for any seeded user. Never point a production app at it.

## Install and start it

```sh
go install github.com/udibo/oauth2/go/cmd/udibo-oauth2@latest
udibo-oauth2 idp dev
```

With no config it listens on `http://127.0.0.1:9000` and prints what it seeded:

- the user `alice@example.com`, with password `password`;
- the confidential client `dev-client`, with secret `dev-secret`;
- the public client `dev-public-client`.

Each client allows redirects to `http://localhost:3000/callback`, `:5173` and `:8000`. It also prints an admin token for the `x-admin-token` header. Set `IDP_ADMIN_TOKEN` or pass `--admin-token` to choose one.

Endpoints sit at the issuer's root, so discovery is at `/.well-known/openid-configuration` and most clients need only the issuer.

## Point your app at it

Give `oauth2.DirectClientOptions` the provider's issuer and client, as in [Sign users in](add-sign-in.md): `Issuer: "http://127.0.0.1:9000"`, `ClientID: "dev-client"` and `ClientSecret: oauth2.MustSecret("dev-secret")`. The issuer must match character for character, including the port, and the redirect URI must be one the provider lists. The client accepts plain `http:` only for a loopback host.

The issuer is fixed at startup, never taken from a request's `Host`. If your app reaches the provider under another name, such as a container's service name, pass that URL with `--issuer`.

## Configure users and clients

`--config idp.json` seeds your own users, clients, scopes and settings. The file format is shared with the TypeScript package's and the Rust crate's `idp dev`, so one file serves all three, and an unknown field is an error. The TypeScript [local identity provider guide](../../../typescript/docs/guides/run-a-local-identity-provider.md) documents every field, the admin endpoints (`reset`, `session`, `tokens`, `state`) and CI recipes. All of it applies here.

The signing key comes from `IDP_SIGNING_KEY`, then the config's `signingKey`. Otherwise one is generated per process. Generate a stable one with `udibo-oauth2 oidc keygen`.

## What it enforces

- The admin endpoints need the admin token, refuse requests with an `Origin` header, and accept only JSON posts, so a page you visit cannot drive them.
- It binds loopback by default. Any other address needs `--unsafe-remote-access`. Then anyone on that network can sign in with a seeded password.
- On loopback it answers only its issuer's host and the loopback names on its port, so a DNS-rebinding page cannot reach it.
- Sign-in and consent forms carry single-use tokens, and the pages cannot be framed.

## In tests

For Go tests, an in-process server is usually simpler than a port: `oauthtest.NewServer` runs the same authorization server with no process to manage. See [Test your integration](testing.md). Use `idp dev` when a browser, another process or another language needs a provider.

The OpenID Foundation's Basic, Config and RP-Initiated Logout plans run against it in CI (`conformance/oidf/run.sh <dir> default go`).

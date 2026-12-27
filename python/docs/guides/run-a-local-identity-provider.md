# Run a local identity provider

`udibo-oauth2 idp dev` runs a real OAuth 2.0 and OpenID Connect provider on a
port of your machine, seeded from a JSON file: the package's own
authorization server over in-memory services, with a sign-in page, an
optional consent screen, logout and a test control API. Point your app at it
to sign in without an account anywhere, a shared development tenant or a
network round trip.

> **Development and CI only.** State is lost on exit, seeded passwords are
> plain text, and the `/__admin/` endpoints mint tokens for any seeded user.
> Never point a production app at it.

## Install and start it

The command comes with the package:

```sh
pip install udibo-oauth2
udibo-oauth2 idp dev
```

With no config it listens on `http://127.0.0.1:9000` and prints what it
seeded: the user `alice@example.com` (password `password`), the confidential
client `dev-client` (secret `dev-secret`) and the public client
`dev-public-client`, each allowing redirects to
`http://localhost:3000/callback`, `:5173` and `:8000`. It also prints an admin
token for the `x-admin-token` header; set `IDP_ADMIN_TOKEN` to choose one.

Endpoints sit at the issuer's root, so discovery is at
`/.well-known/openid-configuration` and most clients need only the issuer.

## Point your app at it

With the BFF from [Sign users in](add-sign-in.md), the provider's issuer and
client become the client's settings:

```python no_run
from udibo.oauth2.client import DirectClient

client = DirectClient(
    issuer="http://127.0.0.1:9000",
    client_id="dev-client",
    client_secret="dev-secret",
    redirect_uri="http://localhost:3000/callback",
)
```

The issuer must match character for character, including the port, and the
redirect URI must be one the provider lists. `DirectClient` accepts plain
`http:` only for a loopback host, and reaches loopback addresses by default.
A resource server's token reader does not: give it
`transport=AiohttpTransport(allow_private_network=True)` to read this
provider's keys.

The issuer is fixed at startup, never taken from a request's `Host`. If your
app reaches the provider under another name, such as a container's service
name, pass that URL with `--issuer`, and give the client
`allow_insecure_endpoints=True` for a non-loopback `http:` issuer.

## Configure users and clients

`--config idp.json` seeds your own users, clients, scopes and settings. The
file format is shared with the TypeScript package's `idp dev`, so one file
serves both, and an unknown field is an error. The TypeScript
[local identity provider guide](../../../typescript/docs/guides/run-a-local-identity-provider.md)
documents every field, the admin endpoints (`reset`, `session`, `tokens`,
`state`) and CI recipes; all of it applies here.

Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

The signing key comes from `IDP_SIGNING_KEY`, then the config's
`signingKey`; otherwise one is generated per process. Generate a stable one
with `udibo-oauth2 oidc keygen`.

## What it enforces

- The admin endpoints need the admin token, refuse requests with an `Origin`
  header, and accept only JSON posts, so a page you visit cannot drive them.
- It binds loopback by default. Any other address needs
  `--unsafe-remote-access`; then anyone on that network can sign in with a
  seeded password.
- On loopback it answers only its issuer's host and the loopback names on its
  port, so a DNS-rebinding page cannot reach it.
- Sign-in and consent forms carry single-use tokens, and the pages cannot be
  framed.

## In tests

For Python tests, an in-process server is usually simpler than a port:
`create_memory_authorization_server` runs the same authorization server with
no process to manage. See [Test your integration](testing.md). Use `idp dev`
when a browser, another process or another language needs a provider.

The OpenID Foundation's Basic and Config OP plans run against `idp dev` in CI
(`conformance/oidf/run.sh <dir> default python`).

# Run a local identity provider

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

`udibo-oauth2 idp dev` runs a real OAuth 2.0 and OpenID Connect provider on a
port of your machine, seeded from a JSON file: the crate's own authorization
server over in-memory stores, with a sign-in page, an optional consent screen,
logout and a test control API. Point your app at it to sign in without an
account anywhere, a shared development tenant or a network round trip.

> **Development and CI only.** State is lost on exit, seeded passwords are
> plain text, and the `/__admin/` endpoints mint tokens for any seeded user.
> Never point a production app at it.

## Install and start it

The command line is the `udibo-oauth2-cli` crate:

```sh
cargo install udibo-oauth2-cli
udibo-oauth2 idp dev
```

If your shell cannot find `udibo-oauth2`, add Cargo's binary directory
(usually `$HOME/.cargo/bin`) to your `PATH`. To run the CLI from a checkout
instead, use `cargo run -p udibo-oauth2-cli -- idp dev` from `rust/`.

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

```rust
# fn client() -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;

use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2::transport::ReqwestHttpClient;

let http = ReqwestHttpClient::builder().allow_private_network(true).build()?;
let client = DirectClient::new(
    DirectClientOptions::new("dev-client", Arc::new(http))
        .with_issuer("http://127.0.0.1:9000")
        .with_client_secret("dev-secret")
        .with_redirect_uri("http://localhost:3000/callback"),
)?;
# let _ = client;
# Ok(())
# }
```

The issuer must match character for character, including the port, and the
redirect URI must be one the provider lists. `DirectClient` accepts plain
`http:` only for a loopback host; `ReqwestHttpClient` refuses private and
loopback addresses unless you allow them, as here.

The issuer is fixed at startup, never taken from a request's `Host`. If your
app reaches the provider under another name, such as a container's service
name, pass that URL with `--issuer`, and give the client
`with_allow_insecure_endpoints(true)` for a non-loopback `http:` issuer.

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
  `--unsafe-remote-access`, which also turns off one-click sign-in; then anyone
  on that network can sign in with a seeded password.
- On loopback it answers only its issuer's host and the loopback names on its
  port, so a DNS-rebinding page cannot reach it.
- Sign-in and consent forms carry single-use tokens, and the pages cannot be
  framed.

## In tests

For Rust tests, an in-process server is usually simpler than a port:
`MemoryAuthorizationServer` runs the same authorization server with no
process to manage. See [Test your integration](testing.md). Use `idp dev` when
a browser, another process or another language needs a provider.

The OpenID Foundation's Basic and Config OP plans run against `idp dev` in CI
(`conformance/oidf/run.sh <dir> default rust`).

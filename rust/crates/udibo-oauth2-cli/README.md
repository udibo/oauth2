# udibo-oauth2-cli

Install with `cargo install udibo-oauth2-cli --version 0.6.0 --locked`.
The `udibo-oauth2` command line: operator commands for OAuth 2.0 and OpenID Connect deployments built on [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2).

```sh
# A signing key for OIDC_SIGNING_KEY: one private JWK line on stdout,
# guidance on stderr. ES256 unless --alg names RS256 or ML-DSA-44/65/87.
udibo-oauth2 oidc keygen

# Replace a key set's signing key and keep the old one published as previous.
udibo-oauth2 oidc rotate --keys keys.json --out keys.json --token-lifetime 3600

# A local OpenID provider for development and CI.
udibo-oauth2 idp dev --config idp.json
```

`oidc rotate --keys` reads one private JWK (as `oidc keygen` prints it), a list of current keys with the default first, or `{ "current": [...], "previous": [...] }`. `--alg` picks the key to rotate (the default key otherwise) and `--token-lifetime` is the longest lifetime, in seconds, of a token the old key signed. The new set goes to `--out` or, with `--stdout`, to stdout (stdout first when both are given). `--out` must be a regular file or a new path; a symlink, directory or device is refused. The file is written to a temporary `<out>.<random>.tmp` beside it and renamed over the target, so a crash never leaves half a key set. On Unix the new file is mode 0600, owned by the user running the command; if the old file had another owner, group or mode, the command says so, and you restore what the service that reads the keys needs. On Windows the file takes the folder's access list. Error messages never repeat an argument that could be a pasted key.

`udibo-oauth2 <command> --help` prints that command's options and `udibo-oauth2 --version` prints the version.

## `idp dev`

`idp dev` runs a development OpenID provider: the crate's real authorization server over in-memory stores, with a sign-in page, an optional consent screen, logout, CORS for the configured clients' origins, and test endpoints under `/__admin/` (`reset`, `session`, `tokens`, `state`). Without `--config` it serves a demo user and two clients; the config file format is the TypeScript package's (see its `idp dev` guide), and an unknown field is an error. It prints the seeded users, clients and an admin token at startup.

See [run a local identity provider](https://www.udibo.com/docs/oauth2/rust/guides/run-a-local-identity-provider) for pairing an app with it.

It is for development and CI only. State is lost on exit, and the admin endpoints mint tokens for any seeded user without a password. They need the startup token in the `x-admin-token` header and refuse browser requests; choose a token of at least 16 characters with `IDP_ADMIN_TOKEN` (preferred, since other local users can read a command line) or `--admin-token`, and it is not printed. On loopback the server answers only its issuer's host and the loopback names on its port, and on a specific address only that address and the issuer's host, so a DNS-rebinding page cannot reach it (a wildcard bind such as `0.0.0.0` answers any host). The sign-in and consent forms carry single-use tokens, and the pages cannot be framed. Binding an address other than loopback needs `--unsafe-remote-access`, turns the one-click sign-in off, and lets anyone on that network sign in with a seeded password and use a seeded client secret (the demo config's are public). On Ctrl-C or `SIGTERM` it waits at most five seconds for open requests; a second signal stops it at once. The signing key comes from `IDP_SIGNING_KEY`, then the config's `signingKey`; otherwise one is generated per process. The OpenID Foundation's Basic and Config OP plans run against it (`conformance/oidf/run.sh <dir> default rust`).

Only `oidc rotate --out` writes to disk. The commands match the TypeScript package's `udibo-oauth2` executable; `udibo-oauth2 <command> --help` lists each command's options.

For production, [compare who operates the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).

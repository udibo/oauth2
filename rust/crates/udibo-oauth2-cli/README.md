# udibo-oauth2-cli

The `udibo-oauth2` command line: operator commands for OAuth 2.0 and OpenID Connect deployments built on [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2).

```sh
# A signing key for OIDC_SIGNING_KEY: one private JWK line on stdout,
# guidance on stderr. ES256 unless --alg names RS256 or ML-DSA-44/65/87.
udibo-oauth2 oidc keygen

# Replace a key set's signing key and keep the old one published as previous.
udibo-oauth2 oidc rotate --keys keys.json --out keys.json --token-lifetime 3600
```

`oidc rotate --keys` reads one private JWK (as `oidc keygen` prints it), a list of current keys with the default first, or `{ "current": [...], "previous": [...] }`. `--alg` picks the key to rotate (the default key otherwise) and `--token-lifetime` is the longest lifetime, in seconds, of a token the old key signed. The new set goes to `--out` (mode 0600 on Unix; a symlink is refused) or, with `--stdout`, to stdout. Error messages never repeat an argument that could be a pasted key.

Only `oidc rotate --out` writes to disk. The commands match the TypeScript package's `udibo-oauth2` executable.

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is not released yet.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).

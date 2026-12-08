# Changelog

## [v0.4.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.2) (2026-12-07)

### Bug fixes

- refuse non-canonical base64url in signed tokens in every language (#789) (1102b0a6)

## [v0.4.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.1) (2026-12-07)

### Bug fixes

- match TypeScript on every differential answer, fuzz, docs, drop binaries (#787) (2f6b1196)

## [v0.4.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.0) (2026-12-07)

Retracted: it shipped committed binaries. Use v0.4.1 or later.

### Breaking changes

- hold tokens, codes and secrets in oauth2.Secret (#786) (d364fa69)

## [v0.3.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.3.0) (2026-12-07)

### Features

- optional PKCE for legacy clients, and pass the OIDF pkce-optional plans (#783) (bfa21f97)

## [v0.2.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.2.0) (2026-12-07)

### Features

- complete passkey verification and private-network error parity (#663) (45f1710d)

### Bug fixes

- assert every spec file and vector field in Go tests (#781) (d4a3ead0)
- bring the Rust security review fixes to Go (#780) (a28c298b)

## [v0.1.0](https://github.com/udibo/oauth2/tree/go/v0.1.0) (2026-12-06)

First release of the Go port.

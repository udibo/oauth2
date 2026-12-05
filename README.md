# Udibo OAuth2

OAuth2 and OpenID Connect toolkits that share one protocol behavior across
languages, proven by one conformance suite.

| Language | Package | Directory |
| --- | --- | --- |
| TypeScript | [`@udibo/oauth2`](https://www.npmjs.com/package/@udibo/oauth2) on npm and [JSR](https://jsr.io/@udibo/oauth2) | [`typescript/`](typescript/README.md) |
| Rust | in progress | [`rust/`](rust/README.md) |

[`conformance/`](conformance/) holds the language-neutral test suite every
implementation runs, and [`conformance/oidf/`](conformance/oidf/README.md) the
OpenID Foundation certification run. [`PORTING.md`](PORTING.md) holds the API
conventions every language follows.

Report security issues as [SECURITY.md](SECURITY.md) describes. Licensed under
the [MIT license](LICENSE).

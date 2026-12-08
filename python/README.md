# udibo-oauth2

OAuth 2.0 and OpenID Connect for Python 3.11 and later: protect your API as a
resource server, sign users in as a client, and run your own authorization
server when you need one.

This is the Python port of [`@udibo/oauth2`](https://jsr.io/@udibo/oauth2). It
is under construction: the work is tracked in
[udibo/oauth2#692](https://github.com/udibo/oauth2/issues/692), and every
release lists what it contains. Like the TypeScript, Rust and Go packages, it is
held to the shared [spec](https://github.com/udibo/oauth2/tree/main/spec) and
[conformance suite](https://github.com/udibo/oauth2/tree/main/conformance), so
the protocol behaves the same in every language.

The distribution is `udibo-oauth2`; import it as `from udibo import oauth2`.
It is not on PyPI yet.

## Versions

The package is 0.x: a minor release may change the API before the joint 1.0
of every port. It supports every CPython release that still receives fixes.

## License

[MIT](https://github.com/udibo/oauth2/blob/main/LICENSE)

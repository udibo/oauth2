# Quick start

You need Go 1.26 or later.

```sh
git clone https://github.com/udibo/oauth2
cd oauth2/go
go test -run 'Example' -v ./docs ./bff
```

That runs four programs, each against a real HTTPS server on your machine:

- `ExampleNewAuthorizationServer` hosts an authorization server and gets a client-credentials token from it. See [Host an authorization server](guides/host-an-authorization-server.md).
- `ExampleIntrospectionTokenReader` protects an API route. Requests without a valid token get a 401 with a Bearer challenge, and a token from the server reaches the route. See [Protect an API](guides/protect-an-api.md).
- `ExampleHandler_Protect` signs a browser in through a backend-for-frontend, keeps its tokens on the server and calls two routes with different scopes. See [Sign users in](guides/add-sign-in.md).
- `ExampleNewServer_signIn` drives the authorization code flow against the in-memory test issuer and moves a manual clock past token expiry. See [Test your integration](guides/testing.md).

To use the module in your own project:

```sh
go get github.com/udibo/oauth2/go@latest
```

Tokens, codes and secrets are `oauth2.Secret` values. Printing or logging one writes `[REDACTED]`; call `Expose` only where the value must leave the process. See [Secrets](../PORTING.md#secrets).

# Quick start

You need Go 1.26 or later.

## Run the published examples

In an empty directory, initialize a module and install the latest release.
Run the examples by package path so Go uses the version in your module.

```sh
go mod init example.com/quickstart
go get github.com/udibo/oauth2/go@latest
go test -mod=mod -run '^Example_verifyJWTAccessTokens$' -v github.com/udibo/oauth2/go/docs
```

The first run downloads test dependencies and updates `go.mod` and `go.sum`.
Look for `PASS: Example_verifyJWTAccessTokens`. Go checks the three responses
in the [API example](guides/protect-an-api.md). The API refuses a token
for another audience with 401, refuses insufficient scope with 403 and
accepts the reader with 200. Go only prints the response bodies if the test fails.

To run all the published examples, including browser sign-in, use
`go test -mod=mod -run Example -v github.com/udibo/oauth2/go/docs github.com/udibo/oauth2/go/bff`.

## Run the examples from a checkout

To edit the examples and run them again, start in a separate directory.

```sh
git clone https://github.com/udibo/oauth2
cd oauth2/go
go test -run 'Example' -v ./docs ./bff
```

Go runs the examples and compares each result with its expected output.
Some examples start a local HTTPS server. Others use an in-process
transport. To run just one, pass its name to `-run`. Start with the
example that matches your integration.

- `ExampleNewAuthorizationServer` hosts an authorization server and gets a client-credentials token from it. See [Host an authorization server](guides/host-an-authorization-server.md).
- `Example_chiIssuer` checks that the token endpoint advertised by [an OAuth2 server in Chi](guides/run-a-local-identity-provider.md#mount-an-oauth2-server-in-chi) matches its mounted route.
- `ExampleIntrospectionTokenReader` protects an API route. Requests without a valid token get a 401 with a Bearer challenge, and a token from the server reaches the route. See [Protect an API](guides/protect-an-api.md).
- `Example_workerJWT` calls a [JWT-only API with client credentials](guides/testing.md#test-a-go-client-credentials-request). A fresh signed token works. An expired token and an opaque token each get a 401.
- `Example_combinedReaders` [checks JWT and opaque bearer tokens](guides/adopt-with-your-current-provider.md#verify-jwt-and-opaque-bearer-tokens-together) on one route. A token issued for another API gets a 401 in either format.
- `Example_verifyJWTAccessTokens` checks a JWT's audience and the scope required for one route. See [JWT verification in Go](guides/protect-an-api.md#verify-a-jwt-access-token-in-go).
- `Example_serverPKCE` checks an S256 challenge and a sign-in callback. See [Sign users in](guides/add-sign-in.md).
- `ExampleHandler_Protect` signs a browser in through a backend-for-frontend, keeps its tokens on the server and calls two routes with different scopes. See [Sign users in](guides/add-sign-in.md).
- `ExampleNewServer_signIn` drives the authorization code flow against the in-memory test issuer and moves a manual clock past token expiry. See [Test your integration](guides/testing.md).

Tokens, codes and secrets are `oauth2.Secret` values. Printing or logging one writes `[REDACTED]`; call `Expose` only where the value must leave the process. See [Secrets](../PORTING.md#secrets).

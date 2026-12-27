# OAuth 2.0 for Go

[![Go CI](https://github.com/udibo/oauth2/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/udibo/oauth2/actions/workflows/go.yml?query=branch%3Amain) [![Coverage](https://codecov.io/gh/udibo/oauth2/branch/main/graph/badge.svg?flag=go)](https://app.codecov.io/gh/udibo/oauth2?flags%5B0%5D=go)

Build OAuth 2.0 and OpenID Connect clients, protect HTTP resources, or host an authorization server with Go 1.26 or later. The root package uses `context.Context`, `net/http`, and a clock supplied by the application.

```sh
go get github.com/udibo/oauth2/go@latest
```

Releases are tagged `go/vX.Y.Z` from `main` automatically when a merged change alters the module. Versions before 1.0 may change the API in a minor release; the [GitHub releases](https://github.com/udibo/oauth2/releases) list what each one changed.

The Go authorization server requires PKCE by default. With `AuthorizationCodeGrant.PKCEOptional`, only a confidential OpenID Connect client can omit the challenge. It must authenticate at the token endpoint and verify its nonce in the signed ID token before using any token. See the [porting notes](PORTING.md) for migration details.

Tokens, codes and secrets are `oauth2.Secret` values. Printing, logging or JSON-encoding one writes `[REDACTED]`; read the value with `Expose` only where it must leave the process, and wrap configuration with `oauth2.NewSecret` (for example `oauth2.NewSecret(os.Getenv("CLIENT_SECRET"))`). A store writes the plain values with the `Stored` forms and wraps them again with `Restore`. A `Secret` handed to a database driver fails instead of storing the placeholder. See [Secrets](PORTING.md#secrets).

Run the [Go quickstart](https://www.udibo.com/docs/oauth2/go/quickstart)
to test a token request and a protected route. The [documentation](docs/index.md)
and [index for coding agents](llms.txt) list the other examples.

Before updating, follow the [0.x upgrade steps for Go](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Call an OAuth API from a service

Create a `DirectClient` with the service's registered client ID and secret, the trusted issuer's token endpoint, and a clock. Request the scope the API requires. The
[client credentials example on pkg.go.dev](https://pkg.go.dev/github.com/udibo/oauth2/go#example-DirectClient.ClientCredentialsToken)
sends a form to a local TLS server. Its [test](example_test.go) expects
`Bearer reports.read`.

To check what happens after the token request,
[call a protected API with client credentials](docs/guides/testing.md#test-a-go-client-credentials-request).
The test verifies a signed worker token, advances the clock past expiry
and checks how the API handles an opaque token. If your issuer sends
both formats, [accept JWT and opaque access tokens on the same route](docs/guides/adopt-with-your-current-provider.md#verify-jwt-and-opaque-bearer-tokens-together).
Check that each token is meant for your API.

## Protect a browser route with an external issuer

Register a confidential client with an HTTPS callback at `/auth/callback` on your application's origin. Construct a `DirectClient` with the provider's issuer URL and the client's credentials. The client discovers the provider's endpoints. Mount a `bff.Handler` at `/auth/` and wrap the API route with `Handler.Protect`. Its `IntrospectionTokenReader` verifies the access token with the issuer, and the route reads the verified identity from `oauth2.RequestToken(r.Context())`.

If Udibo is the issuer, [register a server web app](https://www.udibo.com/docs/identity/get-started#1-register-the-application).
Enter the complete callback URL and create a client secret after saving the application.

The browser starts sign-in at `/auth/login`. Once it returns, same-origin requests to a protected route send the session cookie and an `X-CSRF` header. The example uses a process-local session store. Instances serving the same application need shared sessions and shared atomic storage for pending authorization requests.

The [browser example on pkg.go.dev](https://pkg.go.dev/github.com/udibo/oauth2/go/bff#example-Handler.Protect)
checks a complete sign-in. A request without a session gets 401. After
sign-in, the [test](bff/example_test.go) reads a report successfully,
then gets 403 on the admin route and 403 when it omits the CSRF header.

Run both examples from the repository's `go/` directory.

```sh
go test -run '^(ExampleDirectClient_ClientCredentialsToken|ExampleHandler_Protect)$' -v . ./bff
```

Three runnable programs show whole applications: an API that accepts tokens, a web app that signs in at an outside identity provider, and a web app that is its own identity provider. See [examples](examples/README.md).

## Try a Go OAuth2 server in 20 lines

Use the [Go guides](https://www.udibo.com/docs/oauth2/go) to choose an
integration. If you are deciding where to host sign-in,
[compare who runs the issuer and stores accounts](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

To check server discovery in a fresh directory, install the test helper.

```sh
go mod init example.com/issuer
go get github.com/udibo/oauth2/go/oauthtest@latest
```

Save the function below in `issuer_test.go` under
`package issuer_test`. Import `context`, `encoding/json`, `fmt`, `time`
and `github.com/udibo/oauth2/go/oauthtest`.

<!-- example: docs/issuer_example_test.go/Example_discovery -->
```go
func Example_discovery() {
	const origin = "https://issuer.example"
	server, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{Issuer: origin, Clock: time.Now})
	if err != nil {
		panic(err)
	}
	response, err := server.HTTPClient.Get(origin + "/.well-known/oauth-authorization-server")
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	var metadata struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(response.StatusCode, metadata.TokenEndpoint)
	// Output: 200 https://issuer.example/token
}
```

Run `go test -run '^Example_discovery$' -v`. The example checks the
token URL that a client discovers. The test HTTP client talks to an
in-memory issuer, so the example needs no listener or network access.

| Task | Where to start |
| --- | --- |
| Mount a Go authorization server in a `net/http` app | [Check routing and token requests](docs/guides/host-an-authorization-server.md) |
| Route an OAuth2 server through Chi | [Match discovery to a mounted token endpoint](docs/guides/run-a-local-identity-provider.md#mount-an-oauth2-server-in-chi) |
| Run an OpenID Connect (OIDC) provider in Go | [Check the issuer and public key set URL](docs/guides/run-a-local-identity-provider.md#check-openid-connect-discovery-from-go) |
| Verify access tokens in an API | [Choose local verification or introspection](docs/guides/protect-an-api.md) |

For the client side, [try the Go OIDC client with S256 PKCE](docs/guides/add-sign-in.md#test-server-side-pkce-in-go).
The test exchanges an authorization code with an in-process provider
and checks for an ID token in the response.

## Packages and contracts

| Package | Use it for |
| --- | --- |
| `oauth2` | Direct clients, token readers, resource middleware, authorization servers and grants |
| `bff` | Browser sign-in and sessions, local resource protection and proxying to a separate API |
| `identity` | Password credentials, external identity providers, sessions and identity management |
| `identity/passkey` | WebAuthn registration and authentication |
| `oauthtest` | A seeded issuer, a controllable clock and application test fixtures |
| `contracttest` | Running the shared behavioral contracts against store implementations |

The [shared operator guides](../docs/README.md) (deployment, hardening, known limitations, key rotation, failure recovery) name things the TypeScript way; the export map translates them. The [export map](EXPORTS.md) maps TypeScript names to Go APIs. The [porting notes](PORTING.md) explain grant dependencies, exchange outcomes, store atomicity, clock rules and deployment choices. The [vector inventory](VECTORS.md) identifies the shared inputs covered by the Go tests.

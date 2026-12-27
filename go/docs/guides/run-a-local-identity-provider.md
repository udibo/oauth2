# Run a local identity provider

`udibo-oauth2 idp dev` runs an OAuth 2.0 and OpenID Connect provider
on your machine. Use the built-in account to try sign-in over loopback,
or load users and clients from a JSON file. The provider keeps state
in memory and supports a consent screen, logout and a test control API.

> **Development and CI only.** State is lost on exit, seeded passwords are plain text, and the `/__admin/` endpoints mint tokens for any seeded user. Never point a production app at it.

If the issuer runs inside your Go application,
[check its routes with Chi](#mount-an-oauth2-server-in-chi) or
[test discovery in memory](#check-openid-connect-discovery-from-go).
Neither example needs the CLI.

## Install and start it

```sh
go install github.com/udibo/oauth2/go/cmd/udibo-oauth2@latest
udibo-oauth2 idp dev
```

By default the provider listens on `http://127.0.0.1:9000`.
The CLI prints the listening address and issuer. To try a sign-in,
use the built-in user and one of the two clients.

- Sign in as `alice@example.com` with password `password`.
- For a confidential client, use `dev-client` with secret `dev-secret`.
- For a public client, use `dev-public-client`.

Both clients accept `http://localhost:3000/callback` and the same URL
on ports 5173 and 8000. The CLI prints a generated admin token for
the `X-Admin-Token` header. If you supply one with `IDP_ADMIN_TOKEN`
or `--admin-token`, the CLI prints only its source.

Endpoints sit at the issuer's root, so discovery is at `/.well-known/openid-configuration` and most clients need only the issuer.

## Point your app at it

Give `oauth2.DirectClientOptions` the provider's issuer and client, as in [Sign users in](add-sign-in.md): `Issuer: "http://127.0.0.1:9000"`, `ClientID: "dev-client"` and `ClientSecret: oauth2.MustSecret("dev-secret")`. The issuer must match character for character, including the port, and the redirect URI must be one the provider lists. The client accepts plain `http:` only for a loopback host.

The issuer is fixed at startup, never taken from a request's `Host`. If your app reaches the provider under another name, such as a container's service name, pass that URL with `--issuer`.

Before switching back to an existing provider,
[record the client registration, callback and requested scopes](adopt-with-your-current-provider.md#before-you-change-code).
Use separate credentials for each environment. When using Udibo Identity,
[register the development client in your tenant](use-udibo.md#what-you-need).

## Configure users and clients

`--config idp.json` seeds your own users, clients, scopes and settings. Go rejects unknown fields. See the shared configuration examples and admin routes in the TypeScript [local identity provider guide](../../../typescript/docs/guides/run-a-local-identity-provider.md).

Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

The signing key comes from `IDP_SIGNING_KEY`, then the config's `signingKey`. Otherwise one is generated per process. Generate a stable one with `udibo-oauth2 oidc keygen`.

## What it enforces

- The admin endpoints require the admin token and refuse requests
  with an `Origin` header. Read state with `GET /__admin/state`.
  Send a JSON POST to `/__admin/reset`, `/__admin/session` or
  `/__admin/tokens`.
- It binds loopback by default. Any other address needs `--unsafe-remote-access`. Then anyone on that network can sign in with a seeded password.
- On loopback it answers only its issuer's host and the loopback names on its port, so a DNS-rebinding page cannot reach it.
- Sign-in and consent forms carry single-use tokens, and the pages cannot be framed.

## In tests

For Go tests, an in-process server is usually simpler than a port: `oauthtest.NewServer` runs the same authorization server with no process to manage. See [Test your integration](testing.md). Use `idp dev` when a browser, another process or another language needs a provider.

For a first check without a repository checkout,
[discover the OAuth token endpoint in a fresh Go module](../../README.md#try-a-go-oauth2-server-in-20-lines).
The OpenID Connect test below checks the issuer and the public
key set URL.

The [Go quickstart](../quickstart.md) includes two examples you can run
without a listener. One exchanges an authorization code. The other
checks that an access token meant for another API fails validation.

CI runs the OpenID Foundation's Basic and Config test plans against
the CLI provider with `conformance/oidf/run.sh <dir> default go`.
The `pkce-optional` profile adds the RP-Initiated Logout plan.

### Check OpenID Connect discovery from Go

The CLI generates a signing key if you omit one. In an in-process
`oauthtest` fixture, supply keys explicitly to enable OpenID Connect.
This test checks the issuer identifier and the public key set URL
that a relying party would discover.

Run `go test ./docs -run '^Example_openIDDiscovery$' -v` in the
repository's `go/` directory. The [test file](../issuer_example_test.go)
includes the imports.

Use `Example_openIDDiscovery` with the imports and helpers in [`docs/issuer_example_test.go`](../../docs/issuer_example_test.go).

<!-- example: docs/issuer_example_test.go/Example_openIDDiscovery -->
```go
func Example_openIDDiscovery() {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		panic(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		panic(err)
	}
	server, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{
		Clock: time.Now, SigningKeys: keys,
	})
	if err != nil {
		panic(err)
	}
	response, err := server.HTTPClient.Get("https://issuer.example/.well-known/openid-configuration")
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	var metadata struct {
		Issuer string `json:"issuer"`
		Keys   string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(response.StatusCode, metadata.Issuer, metadata.Keys)
	// Output: 200 https://issuer.example https://issuer.example/jwks
}
```

How does discovery change when an issuer has a path? The Go test
uses an in-memory issuer with no path. In the
[OIDC discovery checker](https://www.udibo.com/tools/discovery),
choose **Use example**, then **Check documents**. The example issuer ends
in `/tenant`, so **Discovery URL** keeps `/tenant` before
`/.well-known/openid-configuration`. The checker reads the example
documents locally and never calls either issuer.

A new key works for an isolated test. For a persistent issuer, store
signing keys securely and plan rotation so clients can verify tokens
issued before a restart. If you see a 404 for OpenID discovery, check
that you configured signing keys and mounted the correct
[authorization server routes](host-an-authorization-server.md).

## Mount an OAuth2 server in Chi

Keep OAuth metadata at `/.well-known/oauth-authorization-server` for an
issuer at the origin. To put the token endpoint at `/oauth/token`, set
that path in `AuthorizationServerOptions.Endpoints` and mount the handler
at `/oauth`. [Chi's Mount](https://pkg.go.dev/github.com/go-chi/chi/v5@v5.5.0#Mux.Mount)
passes the original request path to the handler. Stripping the prefix
would turn a request for `/oauth/token` into an unknown route.

Run `go test ./docs -run '^Example_chiIssuer$' -v` in the repository's
`go/` directory. The [test file](../chi_example_test.go) uses Chi v5
and an empty client registry. It checks routing without issuing tokens.
The issuer uses the client credentials grant and serves OAuth metadata.
The OpenID discovery example above uses a separate issuer with signing keys.

Use `Example_chiIssuer` with the imports and helpers in [`docs/chi_example_test.go`](../../docs/chi_example_test.go).

<!-- example: docs/chi_example_test.go/Example_chiIssuer -->
```go
func Example_chiIssuer() {
	const origin = "https://issuer.example"
	clients, err := oauthtest.NewDirectory(context.Background(), nil, nil, identity.PBKDF2PasswordHasher{})
	if err != nil {
		panic(err)
	}
	tokens, err := oauth2.NewMemoryTokenStore(time.Now, clients.ModelLookup())
	if err != nil {
		panic(err)
	}
	endpoints := map[oauth2.ServerEndpoint]string{}
	for _, endpoint := range oauth2.ServerEndpoints() {
		if endpoint != oauth2.EndpointMetadata {
			endpoints[endpoint] = "/oauth" + string(endpoint)
		}
	}
	issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: origin, Endpoints: endpoints,
		Services:          oauth2.ServerServices{Clock: time.Now, Clients: clients, Tokens: tokens},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
	if err != nil {
		panic(err)
	}
	router := chi.NewRouter()
	router.Handle(string(oauth2.EndpointMetadata), issuer)
	router.Mount("/oauth", issuer)
	get := func(url string) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		router.ServeHTTP(result, httptest.NewRequest(http.MethodGet, url, nil))
		return result
	}
	discovery := get(origin + "/.well-known/oauth-authorization-server")
	var metadata struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := json.NewDecoder(discovery.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(discovery.Code, metadata.TokenEndpoint)
	token := get(metadata.TokenEndpoint)
	fmt.Println(token.Code, token.Header().Get("Allow"))
	fmt.Println(get(origin + "/token").Code)
	// Output:
	// 200 https://issuer.example/oauth/token
	// 405 POST
	// 404
}
```

The first request uses the
[RFC 8414 metadata URL](https://www.rfc-editor.org/rfc/rfc8414.html#section-3.1).
The test then follows the advertised URL with GET. A 405 with
`Allow: POST` shows that the request reached the token handler.
The old path at `/token` returns 404. If the advertised URL also
returns 404, compare the configured endpoint paths with the prefix
Chi forwards. To make a real POST, [register a service client and
request a token](host-an-authorization-server.md#register-clients).

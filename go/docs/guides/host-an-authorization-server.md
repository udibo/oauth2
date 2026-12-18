# Host an authorization server

`oauth2.NewAuthorizationServer` returns an `http.Handler` that serves the token, introspection and revocation endpoints and discovery metadata. It also serves the authorization and device endpoints and the OpenID endpoints for each grant and option you enable. It does not store anything itself. You give it your client registry and token stores, and it calls them.

## Register clients

The server looks clients up through `oauth2.ServerClients`. Keep a hash of each confidential client's secret, never the secret, and compare in constant time. This registry keeps SHA-256 digests in memory. Your application loads the same data from its database.

<!-- example: docs/examples_test.go/clientRegistry -->
```go
// clientRegistry keeps registrations and SHA-256 digests of client secrets.
// Production applications load these from their database.
type clientRegistry struct {
	clients map[string]*oauth2.RegisteredClient
	digests map[string][32]byte
}
```

<!-- example: docs/examples_test.go/LookupClient -->
```go
func (r clientRegistry) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	return r.clients[id], nil
}
```

<!-- example: docs/examples_test.go/VerifyClientSecret -->
```go
func (r clientRegistry) VerifyClientSecret(_ context.Context, client oauth2.Client, secret string) (bool, error) {
	want, ok := r.digests[client.ClientID()]
	got := sha256.Sum256([]byte(secret))
	return ok && subtle.ConstantTimeCompare(want[:], got[:]) == 1, nil
}
```

A random 32-byte secret gives SHA-256 enough to work with. A secret a person chose needs a slow password hash instead (see `identity.PasswordHasher`).

## Mount the server

Pick the grants you need. Each grant is off until you set its options. Token storage here is `oauth2.MemoryTokenStore`, which suits one process and tests. Production needs stores that share state across instances and implement the atomic operations the [extension reference](../extension-points.md) lists. Run the shared contract suites in `contracttest` against them.

<!-- example: docs/examples_test.go/startIssuer -->
```go
// startIssuer hosts an authorization server that issues client-credentials
// tokens to "reports-worker" and lets "reports-api" introspect them.
func startIssuer(clock oauth2.Clock) (*httptest.Server, error) {
	registry := clientRegistry{clients: map[string]*oauth2.RegisteredClient{}, digests: map[string][32]byte{}}
	registry.add("reports-worker", "worker-secret", oauth2.ClientCredentialsGrantType)
	registry.add("reports-api", "api-secret")
	lookup := oauth2.ModelLookup{Client: func(ctx context.Context, id string) (oauth2.Client, error) {
		if r, _ := registry.LookupClient(ctx, id); r != nil {
			return r.Client, nil
		}
		return nil, nil
	}, User: func(context.Context, string) (oauth2.User, error) {
		return nil, nil // This issuer has no users; it serves machine clients only.
	}}
	tokens, err := oauth2.NewMemoryTokenStore(clock, lookup)
	if err != nil {
		return nil, err
	}
	server := httptest.NewUnstartedServer(nil)
	issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer:            "https://" + server.Listener.Addr().String(),
		Scopes:            []string{"reports.read"},
		Services:          oauth2.ServerServices{Clients: registry, Tokens: tokens, Clock: clock},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
	if err != nil {
		return nil, err
	}
	server.Config.Handler = issuer
	server.StartTLS()
	return server, nil
}
```

The issuer must be the public HTTPS origin clients use. Behind a proxy, set it to the external URL, not the address the process listens on.

## Check the routes on a shared HTTP server

A Go authorization server implements `http.Handler`. Register the paths
you expose on your router. Keep the original request path when passing
it to the issuer. The following [ServeMux](https://pkg.go.dev/net/http#ServeMux)
example probes two issuer routes and an unrelated health check.

From the repository's `go/` directory, run
`go test ./docs -run '^Example_issuerRoutes$' -v`.
The [test file](../issuer_example_test.go) includes the imports.

<!-- example: docs/issuer_example_test.go/Example_issuerRoutes -->
```go
func Example_issuerRoutes() {
	issuer, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{Clock: time.Now})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/token", issuer)
	mux.Handle("/.well-known/oauth-authorization-server", issuer)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/token", "/health"} {
		req := httptest.NewRequest(http.MethodGet, "https://issuer.example"+path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		fmt.Println(path, rec.Code, rec.Header().Values("Allow"))
	}
	// Output:
	// /.well-known/oauth-authorization-server 200 []
	// /token 405 [POST]
	// /health 204 []
}
```

The 405 with `Allow: POST` tells you the token handler received the
request. A 404 there calls for a route check. Compare the public token
URL with the path that reaches the handler. For example, registering
only `/oauth2/` leaves root discovery outside that handler. If you
move the endpoints, [check discovery](../../README.md#try-a-go-oauth2-server-in-20-lines)
and use the returned token URL.

This probe covers only metadata and token routing. Register the rest
of the endpoints your issuer advertises before using it with clients.
Use persistent services for those endpoints in production.

## Get a token

<!-- example: docs/examples_test.go/ExampleNewAuthorizationServer -->
```go
func ExampleNewAuthorizationServer() {
	server, err := startIssuer(time.Now)
	if err != nil {
		panic(err)
	}
	defer server.Close()

	worker, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-worker", ClientSecret: oauth2.MustSecret("worker-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	scope, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	token, err := worker.ClientCredentialsToken(context.Background(), scope)
	if err != nil {
		panic(err)
	}
	fmt.Println(token.TokenType, token.Scope)
	// Output: Bearer reports.read
}
```

`DirectClient` discovers the token endpoint from the issuer's metadata.

## How do I issue JWT access tokens in Go?

Choose the access token format on the registered client. In the example
below, `workerIssuer` creates a test server for one worker and one API.
Pass `"jwt"` to sign the worker's access tokens or `"opaque"` to issue
opaque values. The worker sends the same client credentials grant in
either case. Never let a token request choose the format.

Use the [client registry](#register-clients) above. The model lookup
recognizes just the registered worker. The example doesn't sign in a user.

<!-- example: docs/worker_example_test.go/workerModels -->
```go
func workerModels() oauth2.ModelLookup {
	return oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if id == "reports-worker" {
				return serviceClient(id), nil
			}
			return nil, nil
		},
		User: func(context.Context, string) (oauth2.User, error) { return nil, nil },
	}
}
```

The server and generator share signing keys so the server can publish
the public key through its JWKS. Set the audience to the API's identifier.
This example creates a fresh key for each test server. For deployment,
[plan for rotation](../../../docs/production-deployment.md#signing-keys-and-rotation) before issuing tokens.

<!-- example: docs/worker_example_test.go/workerIssuer -->
```go
func workerIssuer(clock oauth2.Clock, format string, credential oauth2.Secret) *httptest.Server {
	registry := clientRegistry{clients: map[string]*oauth2.RegisteredClient{}, digests: map[string][32]byte{}}
	registry.add("reports-worker", credential.Expose(), oauth2.ClientCredentialsGrantType)
	registry.clients["reports-worker"].AccessTokenFormat = format
	tokens, err := oauth2.NewMemoryTokenStore(clock, workerModels())
	if err != nil {
		panic(err)
	}
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		panic(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		panic(err)
	}

	server := httptest.NewUnstartedServer(nil)
	issuer := "https://" + server.Listener.Addr().String()
	generator, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{
		Issuer: issuer, Audience: "https://reports.example", Clients: registry,
		SigningKeys: keys, Clock: clock,
	})
	if err != nil {
		panic(err)
	}
	server.Config.Handler, err = oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: issuer, SigningKeys: keys, Scopes: []string{"reports.read"},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
		Services:          oauth2.ServerServices{Clients: registry, Tokens: tokens, Generator: generator, Clock: clock},
	})
	if err != nil {
		panic(err)
	}
	server.StartTLS()
	return server
}
```

Be explicit about both formats. When the registration omits
`AccessTokenFormat`, the server's built-in generator defaults to
opaque values. The standalone `NewJWTTokenGenerator` used here defaults
to JWTs. It honors the registered format because we pass `Clients`.

Run the [worker test](testing.md#test-a-go-client-credentials-request)
to verify that a JWT reaches the intended API and that the API rejects
an opaque token when configured for JWTs alone.

## Enable more

- **Authorization code** (`AuthorizationCodeGrant`): you supply `Approve`, which signs the user in and asks for consent in your own pages. PKCE is required unless you set `PKCEOptional` for legacy clients.
- **Refresh tokens** (`RefreshTokenGrant`): rotation and reuse detection are on by default.
- **OpenID Connect**: set `SigningKeys` to issue ID tokens and serve UserInfo and JWKS. `UserClaims` adds profile claims for the scopes granted.
- **Device code**, **token exchange** and **password**: see their option types in the package documentation.
- **Introspection**: by default any confidential client may introspect any token. Set `CanIntrospect` if ordinary client credentials can reach the endpoint.

Before deploying, work through the [deployment checklist](../../../docs/hardening-checklist.md).

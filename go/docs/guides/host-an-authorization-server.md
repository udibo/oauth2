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

## Enable more

- **Authorization code** (`AuthorizationCodeGrant`): you supply `Approve`, which signs the user in and asks for consent in your own pages. PKCE is required unless you set `PKCEOptional` for legacy clients.
- **Refresh tokens** (`RefreshTokenGrant`): rotation and reuse detection are on by default.
- **OpenID Connect**: set `SigningKeys` to issue ID tokens and serve UserInfo and JWKS. `UserClaims` adds profile claims for the scopes granted.
- **Device code**, **token exchange** and **password**: see their option types in the package documentation.
- **Introspection**: by default any confidential client may introspect any token. Set `CanIntrospect` if ordinary client credentials can reach the endpoint.

Before deploying, work through the [deployment checklist](../../../docs/hardening-checklist.md).

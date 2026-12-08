# Test your integration

The `oauthtest` package gives tests a real authorization server in memory, seeded users and clients, and a clock you move by hand. Your code talks to it over HTTP the same way it talks to a deployed issuer, without network or sleeps.

## Run a flow against the test issuer

`oauthtest.NewServer` serves `https://issuer.example` through `Server.HTTPClient`, so a `DirectClient` given that client discovers and calls it. `Server.Authorize` stands in for the browser: it approves the first seeded user, or the one you pass, and returns the redirect.

<!-- example: docs/testing_example_test.go/ExampleNewServer_signIn -->
```go
func ExampleNewServer_signIn() {
	ctx := context.Background()
	clock := oauthtest.NewManualClock(time.Unix(1800000000, 0))
	const callback = "https://app.example/auth/callback"
	issuer, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Clock: clock.Now, Hasher: identity.PasswordHasher{Iterations: 1000},
		Scopes: []string{"reports.read"},
		Users:  []oauthtest.UserFixture{{User: person("alex")}},
		Clients: []oauthtest.ClientFixture{{Secret: "app-secret", Registration: oauth2.RegisteredClient{
			Client:       serviceClient("app"),
			GrantTypes:   []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
			RedirectURIs: []string{callback},
		}}},
	})
	if err != nil {
		panic(err)
	}
	app, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: "https://issuer.example", ClientID: "app", ClientSecret: oauth2.MustSecret("app-secret"),
		Clock: clock.Now, HTTPClient: issuer.HTTPClient,
	})
	if err != nil {
		panic(err)
	}
	scope, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}

	// Authorize stands in for the browser: the fixture approves the first
	// seeded user and answers with the redirect to the callback.
	request, err := app.Authorize(ctx, callback, scope)
	if err != nil {
		panic(err)
	}
	approval, err := issuer.Authorize(ctx, request.URL, nil)
	if err != nil {
		panic(err)
	}
	approval.Body.Close()
	token, err := request.Callback(ctx, approval.Header.Get("Location"))
	if err != nil {
		panic(err)
	}
	record, err := issuer.Tokens.GetToken(ctx, token.AccessToken.Expose())
	if err != nil {
		panic(err)
	}
	fmt.Println(approval.StatusCode == http.StatusFound, record.User.UserID(), record.Scope)

	// Move the clock past the token's lifetime instead of sleeping.
	if err := clock.Advance(2 * time.Hour); err != nil {
		panic(err)
	}
	fmt.Println("expired:", oauth2.StoredExpired(clock.Now(), record.ExpiresAt, 0))
	// Output:
	// true alex reports.read
	// expired: true
}
```

Pass `Approve` in `ServerOptions` to test consent screens or refusals. `Grants` limits the grants the fixture enables.

## Move time instead of sleeping

`oauthtest.ManualClock` implements `oauth2.Clock` as `clock.Now`. `Advance` moves it forward and refuses to move backwards. Give the same clock to the server, the client and your code to test expiry, refresh and rate limits deterministically.

## Test your stores

If you write your own stores, run the shared behavioral contracts from `contracttest` against them. For example, `contracttest.AuthorizationCodes` checks single use and expiry, and `contracttest.BFFSessions` checks session rotation. The same contracts run against the TypeScript and Rust stores. `contracttest.ClientAuthentication` checks a `ServerClients` implementation.

## Test against a browser

The [BFF example](../../bff/example_test.go) drives sign-in with a cookie jar and the test issuer over HTTPS, then calls protected routes with and without the CSRF header. Copy its `exerciseBrowser` helper for end-to-end tests of your own routes.

## Test an app that signs in with Udibo

`oauthtest/tenant` runs a fake Udibo tenant in your test process. It serves discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission check and the organization endpoints at an HTTPS issuer of your choice. `Tenant.HTTPClient` routes requests for that issuer to it, so no port or certificate is needed. Seed it with `AddUser`, `AddClient`, `AddOrganization`, `AddMember` and `Grant`, mint a token with `IssueAccessToken`, or let your app sign in through it. [Use Udibo's identity service](use-udibo.md) has an example. `contracttest` holds the tenant contract suite that keeps the fake in step with the real service.

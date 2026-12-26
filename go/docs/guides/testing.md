# Test your integration

The `oauthtest` package gives tests a real authorization server in memory, seeded users and clients, and a clock you move by hand. Your code talks to it over HTTP the same way it talks to a deployed issuer, without network or sleeps.

## Run a flow against the test issuer

`oauthtest.NewServer` serves `https://issuer.example` through `Server.HTTPClient`, so a `DirectClient` given that client discovers and calls it. `Server.Authorize` stands in for the browser: it approves the first seeded user, or the one you pass, and returns the redirect.

Use `ExampleNewServer_signIn` with the imports and helpers in [`docs/testing_example_test.go`](../../docs/testing_example_test.go).

<!-- example: docs/testing_example_test.go/ExampleNewServer_signIn -->
```go
func ExampleNewServer_signIn() {
	ctx := context.Background()
	clock := oauthtest.NewManualClock(time.Unix(1800000000, 0))
	const callback = "https://app.example/auth/callback"
	issuer, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Clock: clock.Now, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000},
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

## Test a Go client credentials request

How do you know your API received a usable bearer JWT? Have the
protected handler return the verified client ID in a test. A header
check alone cannot tell you whether the API accepted the token.

Run `go test ./docs -run '^Example_workerJWT$' -v` from the repository's
`go/` directory. The [worker test](../worker_example_test.go) uses the
[local issuer](host-an-authorization-server.md#how-do-i-issue-jwt-access-tokens-in-go)
and a [JWT-only API](protect-an-api.md#verify-a-worker-without-a-signed-in-user).
Each server runs on loopback with its own test credential. The request
to the API stays in memory.

Use `Example_workerJWT` with the imports and helpers in [`docs/worker_example_test.go`](../../docs/worker_example_test.go).

<!-- example: docs/worker_example_test.go/Example_workerJWT -->
```go
func Example_workerJWT() {
	for _, format := range []string{"jwt", "opaque"} {
		clock := oauthtest.NewManualClock(time.Unix(1800000000, 0))
		credential := oauth2.MustSecret(rand.Text())
		issuer := workerIssuer(clock.Now, format, credential)
		defer issuer.Close()
		client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
			Issuer: issuer.URL, ClientID: "reports-worker", ClientSecret: credential,
			HTTPClient: issuer.Client(), Clock: clock.Now,
		})
		if err != nil {
			panic(err)
		}
		scope, err := oauth2.NewScope("reports.read")
		if err != nil {
			panic(err)
		}
		token, err := client.ClientCredentialsToken(context.Background(), scope)
		if err != nil {
			panic(err)
		}
		if token.TokenType != "Bearer" {
			panic("expected a bearer token")
		}

		api := workerAPI(issuer, clock.Now)
		call := func() {
			request := httptest.NewRequest(http.MethodGet, "https://reports.example/reports", nil)
			request.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
			result := httptest.NewRecorder()
			api.ServeHTTP(result, request)
			if result.Code == http.StatusOK {
				fmt.Println(format, result.Code, result.Body.String())
				return
			}
			fmt.Println(format, result.Code)
		}
		call()
		if format == "jwt" {
			if err := clock.Advance(2 * time.Hour); err != nil {
				panic(err)
			}
			call()
		}
	}
	// Output:
	// jwt 200 reports-worker
	// jwt 401
	// opaque 401
}
```

| Output | What the test proved |
| --- | --- |
| `jwt 200 reports-worker` | The worker obtained a signed access token and the API identified the client. |
| `jwt 401` | After the test advances the clock by two hours, the same token has expired. |
| `opaque 401` | An opaque access token from a fresh issuer cannot pass a JWT-only check. |

For an API that needs to accept opaque tokens, test
[introspection](protect-an-api.md#protect-a-route) against the issuer.
If one issuer sends both formats,
[check when the API calls introspection](adopt-with-your-current-provider.md#verify-jwt-and-opaque-bearer-tokens-together)
and verify that a JWT refusal is final.
Keep access tokens and client secrets out of test output.

## Move time instead of sleeping

`oauthtest.ManualClock` implements `oauth2.Clock` as `clock.Now`. `Advance` moves it forward and refuses to move backwards. Give the same clock to the server, the client and your code to test expiry, refresh and rate limits deterministically.

## Test your stores

If you write your own stores, run the shared behavioral contracts from `contracttest` against them. For example, `contracttest.AuthorizationCodes` checks single use and expiry, and `contracttest.BFFSessions` checks session rotation. The same contracts run against the TypeScript and Rust stores. `contracttest.ClientAuthentication` checks a `ServerClients` implementation.

## Resume a sign-in on another client

A Go service can start [a PKCE exchange](add-sign-in.md#test-server-side-pkce-in-go)
on one instance and receive the callback on another. Use
`AuthorizeStoredWithOptions` to save the verifier and a server-chosen
return path. On the callback, restore the initiating browser's binding
from its session and use `CallbackStoredResult` to claim the request.

This test uses two `DirectClient` instances with matching settings and
one shared in-memory store. The second client must recover the original
destination and finish the exchange. The randomly generated binding
stands in for a private session value. Keep it out of URLs and logs.

With Go 1.26, run `go test -v ./docs -run '^Example_storedPKCE$'` from
the repository's `go/` directory. The [test file](../pkce_example_test.go)
includes the imports and the single-client example.

Use `Example_storedPKCE` with the imports and helpers in [`docs/pkce_example_test.go`](../../docs/pkce_example_test.go).

<!-- example: docs/pkce_example_test.go/Example_storedPKCE -->
```go
func Example_storedPKCE() {
	const issuer = "https://issuer.example"
	const callback = "https://app.example/callback"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{callback}}))
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.SignInAs("42", tenant.SignIn{}))
	transport := provider.HTTPClient()
	options := oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "web", Clock: time.Now, HTTPClient: transport,
	}
	first, err := oauth2.NewDirectClient(options)
	must(err)
	second, err := oauth2.NewDirectClient(options)
	must(err)
	pending, err := oauth2.NewMemoryAuthRequestStorage(time.Now, 10)
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	binding := oauth2.NewVerifier()
	login, err := first.AuthorizeStoredWithOptions(ctx, pending, binding, callback,
		oauth2.StoredAuthorizationOptions{Scope: scope, ReturnTo: "/reports"})
	must(err)

	response, err := transport.Get(login)
	must(err)
	defer response.Body.Close()
	location := response.Header.Get("Location")
	exchange, err := second.CallbackStoredResult(ctx, pending, binding, callback, location)
	must(err)
	if exchange.ReturnTo != "/reports" || exchange.Token.IDToken.IsEmpty() {
		panic("incomplete sign-in")
	}
	fmt.Println("Resumed", exchange.ReturnTo)
	// Output: Resumed /reports
}
```

Go checks the output against `Resumed /reports`. This test shares state
within one process. For separate workers use a shared store with atomic
consumption and expiry. Check the implementation with
`contracttest.AuthRequests` and rate-limit sign-in starts. An in-memory
store at capacity can evict a request before its callback arrives.

## Test against a browser

The [BFF example](../../bff/example_test.go) uses a cookie jar and
the test issuer over HTTPS. It exercises the HTTP exchange in Go
without rendering a frontend. Start with `exerciseBrowser` to check
your own routes.

### Test the browser session

Run `go test -count=1 -v ./bff -run '^ExampleHandler_Protect$'` from
the repository's `go/` directory. The test calls `GET /auth/session`
with `X-CSRF: 1` before and after sign-in. This helper checks the
response fields without printing the user's claims.

Use `showSession` with the imports and helpers in [`bff/example_test.go`](../../bff/example_test.go).

<!-- example: bff/example_test.go/showSession -->
```go
func showSession(result *httptest.ResponseRecorder) {
	if result.Code != http.StatusOK {
		panic("expected a session response")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(result.Body.Bytes(), &fields); err != nil {
		panic(err)
	}
	if len(fields) != 4 || fields["user"] == nil || fields["sessionExpiresIn"] == nil || fields["logoutUrl"] == nil {
		panic("unexpected session fields")
	}
	var signedIn bool
	if field := fields["isAuthenticated"]; string(field) == "null" || json.Unmarshal(field, &signedIn) != nil {
		panic("expected an authentication flag")
	}
	fmt.Println("Signed in:", signedIn, "user is null:", string(fields["user"]) == "null")
}
```

| Request | Expected result |
| --- | --- |
| Fresh cookie jar | 200 with `isAuthenticated: false` |
| Same jar after the callback | 200 with `isAuthenticated: true` |
| Signed-in cookie without the header | 403 |
| Signed-in cookie with the header at `/api/reports` | 200 with the verified user ID |
| Same request at `/api/admin` | 403 because the session lacks the admin scope |

The test expects `user` to be null in both session responses.
[Check which claims the app requested](add-sign-in.md#how-does-a-react-app-get-the-signed-in-user-from-go)
before treating a missing name as a failed sign-in.

## Test an app that signs in with Udibo

`oauthtest/tenant` runs a fake Udibo tenant in your test process. It serves discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission check and the organization endpoints at an HTTPS issuer of your choice. `Tenant.HTTPClient` routes requests for that issuer to it, so no port or certificate is needed. Seed it with `AddUser`, `AddClient`, `AddOrganization`, `AddMember` and `Grant`, mint a token with `IssueAccessToken`, or let your app sign in through it. [Use Udibo's identity service](use-udibo.md) has an example. `contracttest` holds the tenant contract suite that keeps the fake in step with the real service.

To [test an organization role on a Go API](protect-an-api.md#enforce-an-organization-role-in-go),
seed one person in two organizations. Give both memberships the same
role and permission. Hold the token's scope fixed and change only its
active organization. A request for the other organization's report
must fail before the handler runs.

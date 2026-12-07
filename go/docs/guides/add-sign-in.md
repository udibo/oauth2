# Sign users in with a backend-for-frontend

A backend-for-frontend (BFF) runs sign-in on your server and keeps the tokens there. The browser only holds an HttpOnly session cookie. Your API routes on the same origin read the user from the session. The `bff` package provides the handler.

## How it works

1. The browser opens `/auth/login`. The handler starts the authorization code flow with PKCE and redirects to the issuer.
2. The issuer signs the user in and redirects to `/auth/callback`. The handler exchanges the code, checks the ID token and starts a session.
3. Browser code calls your API on the same origin with the cookie and an `X-CSRF` header. `Handler.Protect` loads the session, refreshes the access token when needed and verifies it like any API would.
4. `/auth/logout` ends the session and, when the issuer supports it, signs the user out there.

## Set it up

Register a confidential client at your issuer with the callback `https://<your origin>/auth/callback`. This program signs a browser in against a test issuer, then calls two routes with different scope requirements:

<!-- example: bff/example_test.go/ExampleHandler_Protect -->
```go
// ExampleHandler_Protect signs a browser in at a separate HTTPS issuer, then
// uses its session cookie to call two routes with different scope requirements.
func ExampleHandler_Protect() {
	const origin = "https://app.example"
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	issuer := exampleIssuer(origin, clock)
	defer issuer.Close()

	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer.URL, ClientID: "reports", ClientSecret: oauth2.MustSecret("example-secret"),
		Clock: clock, HTTPClient: issuer.Client(),
	})
	if err != nil {
		panic(err)
	}
	read, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	sessions, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		panic(err)
	}
	browser, err := bff.New(bff.Options{
		Client: client, Origin: origin, Clock: clock, Sessions: sessions, Scope: read,
	})
	if err != nil {
		panic(err)
	}

	// Map verified identities into application models. This app recognizes one
	// registered client and uses the issuer's subject as its user ID.
	reader := &oauth2.IntrospectionTokenReader{
		Client: client,
		Lookup: oauth2.ModelLookup{
			Client: func(_ context.Context, id string) (oauth2.Client, error) {
				if id == client.ClientID() {
					return client, nil
				}
				return nil, nil
			},
			User: func(_ context.Context, id string) (oauth2.User, error) {
				return reportUser(id), nil
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/", browser)
	for _, route := range []struct{ path, permission string }{
		{"/api/reports", "reports.read"}, {"/api/admin", "reports.admin"},
	} {
		required, err := oauth2.NewScope(route.permission)
		if err != nil {
			panic(err)
		}
		protected, err := browser.Protect(oauth2.ResourceServerOptions{
			Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
			Clock:    clock, Scope: oauth2.ScopeRequirement{Required: required},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth2.RequestToken(r.Context())
			if token.User == nil {
				http.Error(w, "user required", http.StatusForbidden)
				return
			}
			fmt.Fprintln(w, token.User.UserID())
		}))
		if err != nil {
			panic(err)
		}
		mux.Handle("GET "+route.path, protected)
	}

	exerciseBrowser(mux, origin, issuer)
	// Output:
	// Before sign-in: 401
	// 200 alex
	// Admin: 403
	// Missing CSRF header: 403
}
```

The session cookie defaults to `SameSite=Lax`, `Secure` and `HttpOnly`. The `X-CSRF` header requirement stops cross-site requests from using it.

## Production

- `bff.NewMemorySessionStore` keeps sessions in one process. With more than one instance, implement `bff.SharedSessionStore` over shared storage, and an atomic `oauth2.AuthRequestStorage` for pending sign-ins. Run `contracttest.BFFSessions` and `contracttest.AuthRequests` against them.
- Stores persist the `Stored` forms of sessions so tokens are written as plain values only where you choose. A `Secret` handed straight to a database driver fails instead of storing `[REDACTED]`.
- `Origin` must be the public origin the browser sees.

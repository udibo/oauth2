# Sign users in with a backend-for-frontend

A backend-for-frontend (BFF) runs sign-in on your server and keeps the tokens there. The browser only holds an HttpOnly session cookie. Your API routes on the same origin read the user from the session. The `bff` package provides the handler.

For an Echo server, see the [Echo login test](#test-openid-connect-oidc-login-in-echo).

## How it works

1. The browser opens `/auth/login`. The handler starts the authorization code flow with PKCE and redirects to the issuer.
2. The issuer signs the user in and redirects to `/auth/callback`. The handler exchanges the code, checks the ID token and starts a session.
3. Browser code calls your API on the same origin with the cookie and an `X-CSRF` header, for example `await fetch("/api/reports", { headers: { "X-CSRF": "1" } })`. Use the same header for proxied calls. `Handler.Protect` loads the session, refreshes the access token when needed and verifies it like any API would.
4. `/auth/logout` ends the session and, when the issuer supports it, signs the user out there.

## Try sign-in with Chi on loopback

Use Go 1.26 or later. Save this as `idp.json` in an empty directory.
The built-in clients register `/callback`. The BFF needs `/auth/callback`
on the same host as the app.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Start the [local provider](run-a-local-identity-provider.md) in that directory.

```sh
go run github.com/udibo/oauth2/go/cmd/udibo-oauth2@latest idp dev --config idp.json
```

Keep it running. Copy the complete [Chi app](../chi-browser/main.go)
to `main.go` beside `idp.json`. Keep both terminals open while you test.
In a second terminal run these commands
there. Run `go mod tidy` after saving the file so the module includes
the BFF dependencies as well as the root package.

```sh
go mod init example.com/browser
go get github.com/udibo/oauth2/go@latest github.com/go-chi/chi/v5
go mod tidy
go run .
```

Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show `200 user-alice`.
Choose **Sign out**, then **Orders** again and expect 401. The local
provider can still remember the user.

Chi mounts the BFF at `/auth` without stripping that prefix. The browser
posts the login form and sends `X-CSRF: 1` on the API and logout requests.
The protected route introspects the token and requires `orders:read`.
The sample maps the issuer's subject to a Go type with a `UserID()` method.

Only for local HTTP, set `AllowLoopbackHTTP` on both the client and the
BFF and set `InsecureLoopbackCookies` on the BFF. Use a literal loopback
address throughout. For deployment use HTTPS, remove those flags and
replace the demo credentials and single-process stores.

## Test server-side PKCE in Go

`github.com/udibo/oauth2/go` supports the authorization code flow with
[S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2).
`DirectClient.Authorize` keeps the verifier on a single-use request and
puts a challenge in the URL. The request's `Callback` method checks the
returned URL and sends the verifier to the token endpoint.

Use this test to check the exchange without a browser. The fixture uses
a public client. The confidential backend below also authenticates the
client. The provider and HTTP transport stay inside the test process.

With Go 1.26, run `go test -v ./docs -run '^Example_serverPKCE$'` from
the repository's `go/` directory. For a separate module, run
`go get github.com/udibo/oauth2/go/oauthtest/tenant@latest`, copy the
[complete test file](../pkce_example_test.go) and run `go test -v .`.

Use `Example_serverPKCE` with the imports and helpers in [`docs/pkce_example_test.go`](../../docs/pkce_example_test.go).

<!-- example: docs/pkce_example_test.go/Example_serverPKCE -->
```go
func Example_serverPKCE() {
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
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "web", Clock: time.Now, HTTPClient: transport,
	})
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	login, err := client.Authorize(ctx, callback, scope)
	must(err)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, login.URL, nil)
	must(err)
	query := request.URL.Query()
	if query.Get("code_challenge_method") != "S256" ||
		len(query.Get("code_challenge")) != 43 || query.Has("code_verifier") {
		panic("unexpected authorization URL")
	}
	response, err := transport.Do(request)
	must(err)
	defer response.Body.Close()
	token, err := login.Callback(ctx, response.Header.Get("Location"))
	must(err)
	if token.IDToken.IsEmpty() {
		panic("missing ID token")
	}
	fmt.Println("S256 exchange complete")
	// Output: S256 exchange complete
}
```

The example passes when the browser receives a 43-character challenge
and no verifier, and the client receives an ID token. Keep the request
private to the initiating browser. If the callback can reach a different
instance, [test stored requests](testing.md#resume-a-sign-in-on-another-client)
before connecting your load balancer.

## Set it up

Register a confidential client at your issuer with the callback `https://<your origin>/auth/callback`. For a Udibo tenant, [gather the issuer, client ID and saved secret](https://www.udibo.com/docs/identity/get-started#2-gather-the-configuration)
and check the callback URL against the one you registered.

This program signs a browser in against a test issuer, then calls two routes with different scope requirements:

Use `ExampleHandler_Protect` with the imports and helpers in [`bff/example_test.go`](../../bff/example_test.go).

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
	// Signed in: false user is null: true
	// Before sign-in: 401
	// Signed in: true user is null: true
	// Session without CSRF header: 403
	// 200 alex
	// Admin: 403
	// Missing CSRF header: 403
}
```

The session cookie defaults to `SameSite=Lax`, `Secure` and `HttpOnly`. The `X-CSRF` header requirement stops cross-site requests from using it.

## How does a React app get the signed-in user from Go?

On the same origin, have the frontend send `GET /auth/session` with
`X-CSRF: 1` and the session cookie. The browser handles the cookie.
Read `isAuthenticated` to decide whether to show a sign-in button.
Check the HTTP status before reading the JSON. This handler returns
200 even for an anonymous visitor.

The [example above](#set-it-up) requests `reports.read` alone. It gets
no ID token and sets no `ResolveUser` callback, so `user` stays `null`
even after sign-in. The session lets the browser call `/api/reports`.
That route verifies the access token and returns the user ID `alex`.
A request to `/api/admin` with the same session gets 403.

If your interface needs a display name, return the approved fields
from a protected route such as `/api/me`. Check that the token represents
a user. With OpenID Connect you can also populate the session from
verified ID token claims. Treat fields in `user` as visible to the
browser. Keep access and refresh tokens on the server.

[Check the session response](testing.md#test-the-browser-session)
before and after a callback. Keep authorization decisions on the API.

## Test OpenID Connect (OIDC) login in Echo

Use [`echo.WrapHandler`](https://pkg.go.dev/github.com/labstack/echo/v5@v5.5.0#WrapHandler) to route `/auth/*` to the Go BFF.
Preserve the prefix. The handler expects its login, callback and
session requests under `/auth/`. Register
`https://app.example/auth/callback` with the issuer for this example.

This test starts a login at `/auth/login`, follows the authorization
redirect to a test issuer and sends its response back through Echo. The
cookie jar represents one browser. The `openid` scope asks for an ID
token. The handler verifies that token before exposing claims in the
session.

With Go 1.26, copy the [complete test](../testdata/echo/echo_oidc_test.go)
into an empty module, then run
`go get github.com/udibo/oauth2/go/oauthtest/tenant@latest github.com/labstack/echo/v5@v5.5.0`
and `go test -v -run '^Example_echoLogin$' .`. The fixture has one
signed-in user and a public client. The test needs no network listener.

Use `Example_echoLogin` with the imports and helpers in [`docs/testdata/echo/echo_oidc_test.go`](../../docs/testdata/echo/echo_oidc_test.go).

<!-- example: docs/testdata/echo/echo_oidc_test.go/Example_echoLogin -->
```go
func Example_echoLogin() {
	const origin = "https://app.example"
	const issuer = "https://id.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	idp, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(idp.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{origin + "/auth/callback"}}))
	must(idp.AddUser(ctx, tenant.User{ID: "42", Username: "alex"}))
	must(idp.SignInAs("42", tenant.SignIn{}))
	transport := idp.HTTPClient()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		ClientID: "web", Issuer: issuer, HTTPClient: transport, Clock: time.Now,
	})
	must(err)
	sessions, err := bff.NewMemorySessionStore(time.Now, time.Hour)
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	login, err := bff.New(bff.Options{Origin: origin, Client: client, Sessions: sessions, Clock: time.Now, Scope: scope})
	must(err)

	app := echo.New()
	app.Any("/auth/*", echo.WrapHandler(login))
	jar, err := cookiejar.New(nil)
	must(err)
	get := func(target string, csrf bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
		if csrf {
			req.Header.Set("X-CSRF", "1")
		}
		out := httptest.NewRecorder()
		app.ServeHTTP(out, req)
		res := out.Result()
		defer res.Body.Close()
		jar.SetCookies(req.URL, res.Cookies())
		return out
	}
	start := get(origin+"/auth/login?return_to=%2Freports", false)
	if start.Code != http.StatusFound {
		panic("expected issuer redirect")
	}
	approval, err := transport.Get(start.Header().Get("Location"))
	must(err)
	defer approval.Body.Close()
	callback, err := approval.Location()
	must(err)
	result := get(callback.String(), false)
	fmt.Println(result.Code, result.Header().Get("Location"))
	fmt.Println(get(origin+"/auth/session", false).Code)
	session := get(origin+"/auth/session", true)
	var view struct {
		IsAuthenticated bool
		User            struct {
			Iss string
			Sub string
		}
	}
	must(json.Unmarshal(session.Body.Bytes(), &view))
	fmt.Println(session.Code, view.IsAuthenticated, view.User.Iss == issuer, view.User.Sub)
	// Output:
	// 302 https://app.example/reports
	// 403
	// 200 true true 42
}
```

The callback redirects to `https://app.example/reports`. The first
session check gets 403 because it sends the session cookie without
the CSRF header. With `X-CSRF: 1`, the probe returns the signed-in flag,
the expected issuer and subject `42`.

**If the session is missing**

- A 404 at login can mean the route did not preserve `/auth/`.
- If the callback fails, check the registered URL and confirm the same
  browser brought its pending login cookie back to the app.
- A token issued only for API scopes can leave `user` empty. Request
  `openid` for login and key accounts by both issuer and subject.

For a confidential registration and persistent sessions, follow the
[backend setup](#set-it-up). To enforce scopes on an API
route, [test access with and without the session cookie](testing.md#test-the-browser-session).

## Production

- `bff.NewMemorySessionStore` keeps sessions in one process. With more than one instance, implement `bff.SharedSessionStore` over shared storage, and an atomic `oauth2.AuthRequestStorage` for pending sign-ins. Run `contracttest.BFFSessions` and `contracttest.AuthRequests` against them.
- Stores persist the `Stored` forms of sessions so tokens are written as plain values only where you choose. A `Secret` handed straight to a database driver fails instead of storing `[REDACTED]`.
- `Origin` must be the public origin the browser sees.

# Protect an API

An API checks each request's access token, then reads the verified client, user and scope from the request context. `oauth2.NewResourceHandler` does the checking. It answers a missing or bad token with 401 and a token without the required scope with 403. Both carry the `WWW-Authenticate` challenge RFC 6750 defines.

## Choose how tokens are verified

Does a Bearer header mean the token is a JWT? No.
[Bearer](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1)
describes how the caller presents a token. The issuer might send an
opaque value or a
[JWT access token](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.1).
Choose a reader based on the issuer's token format.

| Tokens your issuer sends | Reader |
| --- | --- |
| Opaque, verified by asking the issuer | `oauth2.IntrospectionTokenReader` |
| Signed JWTs, verified locally with the issuer's keys | `oauth2.JWKSTokenReader` |
| Both formats from one issuer | [`oauth2.CombinedTokenReader`](adopt-with-your-current-provider.md#verify-jwt-and-opaque-bearer-tokens-together) |
| Issued by an authorization server in the same process | The server's `TokenStore` |

Introspection asks the issuer whether a token is active. Local JWT
verification checks the signature and claims on each request. It can reuse
cached public keys, but fetching or refreshing those keys can require a
network call. A revoked token can still pass local verification until expiry.

If you are keeping an existing issuer,
[check its access token format](adopt-with-your-current-provider.md#an-api-that-checks-access-tokens)
before replacing your middleware.

## Protect a route

Run the [Go quickstart examples](../quickstart.md) to see this route reject
a missing token and accept one from the test issuer.

This API authenticates to the issuer as its own confidential client and introspects each token. `Lookup` turns the client and user IDs the issuer reports into your application's types.

Use `ExampleIntrospectionTokenReader` with the imports and helpers in [`docs/examples_test.go`](../../docs/examples_test.go).

<!-- example: docs/examples_test.go/ExampleIntrospectionTokenReader -->
```go
func ExampleIntrospectionTokenReader() {
	server, err := startIssuer(time.Now)
	if err != nil {
		panic(err)
	}
	defer server.Close()

	// The API authenticates to the issuer as its own confidential client.
	api, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-api", ClientSecret: oauth2.MustSecret("api-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	reader := &oauth2.IntrospectionTokenReader{Client: api, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return serviceClient(id), nil },
	}}
	required, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	reports, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: "https://api.example", Tokens: reader},
		Clock:    time.Now,
		Scope:    oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		fmt.Fprintf(w, "reports for %s", token.Client.ClientID())
	}))
	if err != nil {
		panic(err)
	}

	call := func(authorization string) {
		req := httptest.NewRequest(http.MethodGet, "https://api.example/reports", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		rec := httptest.NewRecorder()
		reports.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate"))
			return
		}
		body, _ := io.ReadAll(rec.Body)
		fmt.Println(rec.Code, string(body))
	}
	call("")
	call("Bearer not-a-token")

	worker, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-worker", ClientSecret: oauth2.MustSecret("worker-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	token, err := worker.ClientCredentialsToken(context.Background(), required)
	if err != nil {
		panic(err)
	}
	call("Bearer " + token.AccessToken.Expose())
	// Output:
	// 401 Bearer realm="Service"
	// 401 Bearer realm="Service", error="invalid_token", error_description="Authentication is required to access this resource."
	// 200 reports for reports-worker
}
```

The reader asks on every request, so a revoked token stops working at once. If
the issuer's load matters, set `CacheTTL` to reuse an active answer for that
long, at most five minutes and never past the token's `exp`. Until then, a token
that was revoked, or whose user lost a permission, still works.

`ResourceContext.Origin` is the API's public origin. DPoP proofs are checked against it, so behind a proxy set it to the external origin.

## Verify a JWT access token in Go

Configure `NewJWKSTokenReader` with the expected issuer and the audience
of your API. Pass the reader to `NewResourceHandler` with the route's
required scope. The resulting `http.Handler` checks the token before
calling your application. A token meant for another API must fail even
when it grants the right scope.

Construct one reader and reuse it, since the issuer's keys are cached on it.
It refreshes them every 10 minutes, or sooner when a token names a key it does
not hold, at most every 30 seconds. While refreshes fail it keeps verifying
with the keys it has for up to 24 hours after it last fetched them. A key the
issuer withdraws can therefore be accepted for up to 10 minutes, or up to 24
hours while refreshes fail. If the issuer moves its key endpoint, the reader
does not follow while the old one still answers with a key set, even an empty
one, or cannot be reached. Restart the API to discover the new one. To drop a key at once, restart the API
after the issuer has stopped publishing it.

The fake tenant signs three tokens and answers discovery and key requests
in process. In the repository's `go/` directory, run
`go test ./docs -run '^Example_verifyJWTAccessTokens$' -v`.

To try this in your own Go module, run `go get github.com/udibo/oauth2/go`.
Create `api_test.go` in a new package and start it with `package api_test`.
Import `context`, `fmt`, `net/http`, `net/http/httptest`, `strings`, `time`,
`github.com/udibo/oauth2/go` and `github.com/udibo/oauth2/go/oauthtest/tenant`.
Define [the client type](../examples_test.go) with `type serviceClient string`.
On the next line add `func (id serviceClient) ClientID() string { return string(id) }`.

Append the [example](../jwt_example_test.go) below and run `go test -v`.
The three requests should return 401, 403 and 200 in order.

<!-- example: docs/jwt_example_test.go/Example_verifyJWTAccessTokens -->
```go
func Example_verifyJWTAccessTokens() {
	const issuer = "https://issuer.example"
	const audience = "https://reports.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.AddClient(ctx, tenant.Client{ID: "web", AccessTokenFormat: "jwt", Audience: audience}))
	must(provider.AddClient(ctx, tenant.Client{ID: "other", AccessTokenFormat: "jwt", Audience: "https://billing.example"}))

	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: audience, Algorithms: []string{"ES256"},
		HTTPClient: provider.HTTPClient(), Clock: time.Now,
		Lookup: oauth2.ModelLookup{
			Client: func(_ context.Context, id string) (oauth2.Client, error) {
				return serviceClient(id), nil
			},
			User: func(_ context.Context, id string) (oauth2.User, error) {
				return tenant.User{ID: id}, nil
			},
		},
	})
	must(err)
	required, err := oauth2.NewScope("reports:read")
	must(err)
	reports, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: audience, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		fmt.Fprint(w, token.Client.ClientID())
	}))
	must(err)
	read := func(client, scope, challenge string) {
		granted, err := oauth2.NewScope(scope)
		must(err)
		access, err := provider.IssueAccessToken(ctx, tenant.TokenRequest{
			ClientID: client, UserID: "42", Scope: granted,
		})
		must(err)
		req := httptest.NewRequest(http.MethodGet, audience+"/reports", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		result := httptest.NewRecorder()
		reports.ServeHTTP(result, req)
		if challenge != "" {
			if !strings.Contains(result.Header().Get("WWW-Authenticate"), challenge) {
				panic("missing bearer challenge")
			}
			fmt.Println(result.Code, challenge)
			return
		}
		fmt.Println(result.Code, result.Body.String())
	}
	read("other", "reports:read", "invalid_token")
	read("web", "reports:export", "insufficient_scope")
	read("web", "reports:read", "")
	// Output:
	// 401 invalid_token
	// 403 insufficient_scope
	// 200 web
}
```

| Result | Why it happened | What to check |
| --- | --- | --- |
| 401 [`invalid_token`](https://www.udibo.com/tools/oauth-errors#invalid_token) | The token names the billing API. | Request a token for the reports API. |
| 403 [`insufficient_scope`](https://www.udibo.com/tools/oauth-errors#insufficient_scope) | The token grants export access only. | Request a grant that includes `reports:read`. |
| 200 `web` | The issuer, audience and scope checks passed. | Read the verified client from the request context. |

For a deployed API, use your issuer's HTTPS endpoint and a trusted
configuration for [the issuer and audience](use-udibo.md#protect-your-api).
Replace the fixture's HTTP client with a real transport. The example
projects the verified identifiers directly. If your API requires local
accounts, look up the client and user in those callbacks and reject
unknown identifiers. Check access to the specific report before returning
its contents.

## Protect an MCP endpoint with OAuth in Go

Use [Udibo OAuth2 for Go](../../README.md) to verify the access token
on a remote MCP server. Your HTTP application publishes [protected
resource metadata](https://www.rfc-editor.org/rfc/rfc9728) and adds
`resource_metadata` to its Bearer challenge. The library checks the
token's signature, issuer, audience, expiration and scope.

For `https://notes.example/mcp`, use that full URL as the metadata
`resource` and the expected token audience. A token for
`https://notes.example` alone must fail. Put the metadata at
`/.well-known/oauth-protected-resource/mcp`. Keep both URLs and the
trusted issuer in server configuration.

Use `mcpRoutes` with the imports and helpers in [`docs/mcp_example_test.go`](../../docs/mcp_example_test.go).

<!-- example: docs/mcp_example_test.go/mcpRoutes -->
```go
func mcpRoutes(keys *http.Client, lookup oauth2.ModelLookup,
	next func(http.ResponseWriter, *http.Request, *oauth2.Token)) (http.Handler, error) {
	const origin = "https://notes.example"
	const resource = origin + "/mcp"
	const issuer = "https://issuer.example"
	const metadata = "/.well-known/oauth-protected-resource/mcp"
	const challenge = `Bearer resource_metadata="` + origin + metadata + `", scope="notes:read"`

	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: resource, Algorithms: []string{"ES256"},
		HTTPClient: keys, Clock: time.Now, Lookup: lookup,
	})
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.NewScope("notes:read")
	if err != nil {
		return nil, err
	}
	server, err := oauth2.NewResourceServer(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: scope},
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+metadata, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource": resource, "authorization_servers": []string{issuer},
			"scopes_supported": []string{"notes:read"},
		})
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := oauth2.ParseBearerHeader(r.Header.Get("Authorization")); !ok {
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token, err := server.Authenticate(r.Context(), r)
		if err != nil {
			failure := oauth2.ProtocolError(err)
			switch failure.Code() {
			case "invalid_token", "insufficient_scope":
				w.Header().Set("WWW-Authenticate", challenge+`, error="`+failure.Code()+`"`)
			}
			w.WriteHeader(failure.StatusCode())
			return
		}
		next(w, r, token)
	})
	return mux, nil
}
```

Run `go test ./docs -run '^Example_mcpResource$' -v` from the repository's
`go/` directory. The [example](../mcp_example_test.go) uses an in-memory
issuer and HTTP recorder. No provider account or running MCP client is
needed.

| Request | Expected response |
| --- | --- |
| POST without a token | 401 with the metadata URL and required scope |
| GET that metadata URL | 200 with the resource, issuer and supported scope |
| Token for the origin alone | 401 `invalid_token` |
| Token for the full URL with only `notes:write` | 403 `insufficient_scope` |
| Token for the full URL with `notes:read` | The test handler runs once and returns 204 |

The handler stops at HTTP authorization. Pass the verified caller to
your MCP implementation and check access to each tool and record
before returning data. Apply the same checks to any other MCP methods
you expose. For the client side, [check the challenge and metadata](https://www.udibo.com/docs/identity/mcp-oauth-discovery#check-the-challenge-and-metadata-without-credentials)
before starting sign-in.

## Verify a worker without a signed-in user

For a scheduled job, authorize the verified client and require the
route's scope. A person need not be signed in. The following handler
trusts one [local test issuer](host-an-authorization-server.md#how-do-i-issue-jwt-access-tokens-in-go).
It accepts only signed JWT access tokens for the reports API.
`workerModels` recognizes the worker registered by that issuer.

Use `workerAPI` with the imports and helpers in [`docs/worker_example_test.go`](../../docs/worker_example_test.go).

<!-- example: docs/worker_example_test.go/workerAPI -->
```go
func workerAPI(issuer *httptest.Server, clock oauth2.Clock) http.Handler {
	const origin = "https://reports.example"
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer.URL, Audience: origin, Algorithms: []string{"ES256"},
		Clock: clock, HTTPClient: issuer.Client(), Lookup: workerModels(),
	})
	if err != nil {
		panic(err)
	}
	required, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	handler, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
		Clock:    clock, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := oauth2.RequestToken(r.Context())
		if !ok || token.User != nil {
			panic("expected a verified machine token")
		}
		fmt.Fprint(w, token.Client.ClientID())
	}))
	if err != nil {
		panic(err)
	}
	return handler
}
```

Run the [client and API together](testing.md#test-a-go-client-credentials-request).
The test reads the client ID only inside the protected handler. On a
route that needs a person, check for a user as well.

## Require scopes per route

`ScopeRequirement.Required` lists scopes the token must all hold. Give each route its own handler with its own requirement. A route that needs a user, not a machine client, checks `token.User != nil`.

## Enforce an organization role in Go

Suppose an editor works in two organizations. Can a token for South
publish North's reports? Reject the request even if the same person
can publish in both. Require the organization that owns the report,
the delegated scope, the organization role and the permission for
this operation.

The [Go test](../organization_example_test.go) protects
`POST /north/reports` with a bearer token. It passes a JWT reader
configured for the API's issuer, audience and signing algorithm to
this handler.

Use `publishReports` with the imports and helpers in [`docs/organization_example_test.go`](../../docs/organization_example_test.go).

<!-- example: docs/organization_example_test.go/publishReports -->
```go
func publishReports(reader oauth2.TokenReader, next http.Handler) (http.Handler, error) {
	scope, err := oauth2.NewScope("reports:write")
	if err != nil {
		return nil, err
	}
	north := oauth2.OrganizationID("north")
	policy := oauth2.RequireConditions{
		Scope:        oauth2.ScopeRequirement{Required: scope},
		Organization: &north,
		OrgRoles:     []string{"editor"},
		Permissions:  []string{"reports:publish"},
	}
	return policy.BearerHandler(reader, time.Now, next)
}
```

`OrgRoles` checks the active organization's `org_roles` claim.
`Roles` checks the separate `roles` claim. The example checks the
`reports:publish` permission explicitly. It never assumes that the
role name by itself implies that permission. If the operation also
requires a signed-in person, check for a user on the verified token
before writing.

Run the example with Go 1.26 or later from the repository's `go/`
directory. The [test issuer](testing.md#test-an-app-that-signs-in-with-udibo)
signs a fresh token for each request.

```sh
go test ./docs -run '^Example_organizationPolicy$' -count=1 -v
```

| What changes from a valid request | Result | Publish calls so far |
| --- | --- | --- |
| Read scope only | 403 `insufficient_scope` | 0 |
| Active organization is South | 403 `insufficient_permissions` | 0 |
| Viewer role with publish permission | 403 `insufficient_permissions` | 0 |
| Editor role without publish permission | 403 `insufficient_permissions` | 0 |
| Editor in North with both scope and permission | 204 | 1 |

For routes serving many organizations, resolve the report's owner
from trusted application data. Check that ownership before writing.
The role and permission in a JWT reflect the grant at issuance.
For a decision that needs the latest membership, use
[a current permission check](use-udibo.md#ask-about-permissions-the-token-cannot-answer).

## DPoP

Set `Replay` on `ResourceServerOptions` to accept DPoP-bound tokens. The handler then verifies each proof and answers with a `DPoP` challenge next to the `Bearer` one. A token the issuer bound to a key only works with a proof from that key. Without `Replay` a bound token sent as `Bearer` is refused too; `AcceptBoundTokensAsBearer` turns that off for an API that cannot check proofs yet.

## Errors

Errors your route returns are your own. The handler's own refusals use the error format in `ResourceServerOptions`: OAuth JSON by default, or RFC 9457 Problem Details through `oauth2.ProblemDetailsFormat`.

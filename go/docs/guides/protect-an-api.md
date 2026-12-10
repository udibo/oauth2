# Protect an API

An API checks each request's access token, then reads the verified client, user and scope from the request context. `oauth2.NewResourceHandler` does the checking. It answers a missing or bad token with 401 and a token without the required scope with 403. Both carry the `WWW-Authenticate` challenge RFC 6750 defines.

## Choose how tokens are verified

| Tokens your issuer sends | Reader |
| --- | --- |
| Opaque, verified by asking the issuer | `oauth2.IntrospectionTokenReader` |
| Signed JWTs, verified locally with the issuer's keys | `oauth2.JWKSTokenReader` |
| Either | `oauth2.CombinedTokenReader` |
| Issued by an authorization server in the same process | The server's `TokenStore` |

Introspection costs a request to the issuer per API call but sees revocation at once. Local JWT verification costs nothing per call, and a revoked token works until it expires.

## Protect a route

This API authenticates to the issuer as its own confidential client and introspects each token. `Lookup` turns the client and user IDs the issuer reports into your application's types.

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

`ResourceContext.Origin` is the API's public origin. DPoP proofs are checked against it, so behind a proxy set it to the external origin.

## Require scopes per route

`ScopeRequirement.Required` lists scopes the token must all hold. Give each route its own handler with its own requirement. A route that needs a user, not a machine client, checks `token.User != nil`.

## DPoP

Set `Replay` on `ResourceServerOptions` to accept DPoP-bound tokens. The handler then verifies each proof and answers with a `DPoP` challenge next to the `Bearer` one. A token the issuer bound to a key only works with a proof from that key. Without `Replay` a bound token sent as `Bearer` is refused too; `AcceptBoundTokensAsBearer` turns that off for an API that cannot check proofs yet.

## Errors

Errors your route returns are your own. The handler's own refusals use the error format in `ResourceServerOptions`: OAuth JSON by default, or RFC 9457 Problem Details through `oauth2.ProblemDetailsFormat`.

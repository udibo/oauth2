# Use Udibo's identity service

Udibo handles sign-in and issues tokens. Your Go application handles the
callback, keeps its session and checks access to its data. If you switch
issuers, check the new client registration and the API's expected token
format. Plan separately for account mapping and [active sessions](adopt-with-your-current-provider.md#before-you-change-code).
Changing the client settings alone does not move users or sessions.

You need a Udibo account to register your application. [Create one](https://www.udibo.com/create-account) if you have none. To develop without one, use [the local identity provider](run-a-local-identity-provider.md).

## What you need

Register a confidential application in your tenant's dashboard, as described in [Connect your first application](https://www.udibo.com/docs/identity/get-started). Gather these values for your backend.

| Value | Use |
| --- | --- |
| Issuer URL | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret | The registration for your backend; keep the secret on the server |
| Callback URL | An exact registered URL, such as `https://app.example.com/auth/callback` |
| Token validation | Introspection or JWKS, as configured for the application |

For sign-in with session renewal, check **Authorization code** and
**Refresh token** under **More settings** → **Grants**. A new server app
starts with both selected. For a saved application, choose **Edit** →
**How it signs in** → **Grants**.

After saving, copy the client ID. Open **Credentials** and choose
**Create new secret**. Store the secret on the server when it appears.
You can only see it once.

Request `openid` in your sign-in request. Add `profile` or `email` if your app
needs those claims. The **Allowed scopes** field on the registration form
is for machine clients. Requesting `offline_access` alone won't enable
the **Refresh token** grant.

Use separate registrations and secrets for development and production.

## Sign users in

The [backend for frontend](add-sign-in.md) below discovers endpoints
from `AUTH_ISSUER`. Set the client credentials and the scopes to request.
Set `APP_ORIGIN` to the public origin of your app. With the default
paths, register that origin followed by `/auth/callback` as the redirect
URI. For example, an app at `https://app.example` registers
`https://app.example/auth/callback`.

Use `newSignInApp` with the imports and helpers in [`docs/udibo_example_test.go`](../../docs/udibo_example_test.go).

<!-- sample: sign-in -->
<!-- example: docs/udibo_example_test.go/newSignInApp -->
```go
// newSignInApp mounts the backend-for-frontend for a Udibo tenant at /auth.
func newSignInApp() (http.Handler, error) {
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer:       os.Getenv("AUTH_ISSUER"),
		ClientID:     os.Getenv("AUTH_CLIENT_ID"),
		ClientSecret: oauth2.MustSecret(os.Getenv("AUTH_CLIENT_SECRET")),
		Clock:        time.Now,
	})
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.NewScope(strings.Fields(os.Getenv("AUTH_SCOPES"))...)
	if err != nil {
		return nil, err
	}
	keys, err := bff.NewCookieKeys([][]byte{[]byte(os.Getenv("AUTH_COOKIE_SECRET"))}, client.ClientID(), time.Now)
	if err != nil {
		return nil, err
	}
	browser, err := bff.New(bff.Options{
		Client: client, Origin: os.Getenv("APP_ORIGIN"), Clock: time.Now, Scope: scope,
		EncryptedCookies: &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(time.Now)},
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", browser)
	return mux, nil
}
```

The handler serves `/auth/login`, `/auth/callback`, `/auth/logout` and `/auth/session`. Encrypted cookies hold the session; with several replicas, give `Uses` a shared backend.

## Protect your API

Check the tokens the tenant issues as in [Protect an API](protect-an-api.md): `JWKSTokenReader` with the tenant's issuer and your API's audience for JWT access tokens, or `IntrospectionTokenReader` at the tenant's introspection endpoint for opaque ones.

Udibo tokens can carry an organization and the user's roles and permissions in it. Read them from the verified token's claims in your handler, without another call to the tenant.

A user can be an editor in more than one organization.
[Check the active organization alongside the role](protect-an-api.md#enforce-an-organization-role-in-go)
before the handler changes a resource. An editor token for South
must fail on a report owned by North.

## Ask about permissions the token cannot answer

A token's claims answer for the organization it was issued in, as of when it was issued. For anything else, such as another organization, one of your own resources, or a decision that must be current, ask the tenant's permission check endpoint with the caller's access token:

Use `ExampleCheckPermissions` with the imports and helpers in [`docs/udibo_example_test.go`](../../docs/udibo_example_test.go).

<!-- sample: check-permissions -->
<!-- example: docs/udibo_example_test.go/ExampleCheckPermissions -->
```go
// ExampleCheckPermissions asks a tenant whether the caller may write posts in
// another organization, which the caller's token does not answer.
func ExampleCheckPermissions() {
	ctx := context.Background()
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	udibo, err := tenant.New(ctx, tenant.Options{Issuer: "https://tenant-id.udibo.com", Clock: clock})
	if err != nil {
		panic(err)
	}
	must(udibo.AddUser(ctx, tenant.User{ID: "user-1", Username: "ada@example.com"}))
	must(udibo.AddClient(ctx, tenant.Client{ID: "app"}))
	must(udibo.AddOrganization(tenant.Organization{ID: "org-2", Slug: "writers"}))
	must(udibo.AddMember("org-2", "user-1", tenant.Membership{Permissions: []string{"posts:write"}}))
	accessToken, err := udibo.IssueAccessToken(ctx, tenant.TokenRequest{ClientID: "app", UserID: "user-1"})
	if err != nil {
		panic(err)
	}

	credential, err := oauth2.NewSecret(accessToken)
	if err != nil {
		panic(err)
	}
	answer, err := oauth2.CheckPermissions(ctx, oauth2.PermissionCheck{
		Endpoint:    "https://tenant-id.udibo.com/api/check",
		AccessToken: credential,
		Permissions: []string{"posts:write", "posts:delete"},
		Resource:    &oauth2.CheckResource{Type: "organization", ID: "org-2"},
		HTTPClient:  udibo.HTTPClient(),
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("write:", answer.Results["posts:write"])
	fmt.Println("delete:", answer.Results["posts:delete"])
	// Output:
	// write: true
	// delete: false
}
```

The answer covers only the resource you name. An answer that does not match the question, such as one about another resource or one that leaves out an asked permission, is refused as an error rather than read as a denial. The endpoint must be HTTPS, or a loopback IP address with `AllowLoopbackHTTP` set while you develop, and redirects are refused, so the caller's token goes only where you configured.

## Test the integration

`oauthtest/tenant` answers like a tenant in-process: discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission check and the organization endpoints. The example above uses it. Seed users, clients and organizations, choose who signs in next, and run your app's tests with no network. See [Test your integration](testing.md#test-an-app-that-signs-in-with-udibo).

Before you go live, also check by hand that:

- An expired access token is refreshed and the session continues.
- Signing out ends the session, and a revoked session cannot be restored by a refresh already in flight.
- A user without a permission gets `403` from the routes that need it.

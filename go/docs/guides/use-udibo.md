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

A token's claims reflect the caller's permissions in the active organization when the token was issued. For a fresh decision, ask the tenant's permission check endpoint with the caller's access token.

Ada wants to edit “Field notes” (`post-42`) at Northwind Press (`org-2`). Load the post from trusted storage and use its `OrganizationID` so the caller cannot select another organization.

[Download the Go example](https://www.udibo.com/examples/check-permissions/go.tar.gz). Its `main.go` includes the imports, the `Post` type and the call to `oauth2.NewSecret` that wraps the access token for `checkPost`.

<!-- sample: check-permissions -->
<!-- example: ../examples/check-permissions/go/main.go/checkPost -->
```go
func checkPost(ctx context.Context, client *http.Client, accessToken oauth2.Secret, post Post) ([]string, error) {
	answer, err := oauth2.CheckPermissions(ctx, oauth2.PermissionCheck{
		Endpoint:    "https://northwind.example/api/check",
		AccessToken: accessToken,
		Permissions: []string{"posts:write", "posts:delete"},
		Resource:    &oauth2.CheckResource{Type: "organization", ID: post.OrganizationID},
		HTTPClient:  client,
	})
	if err != nil {
		var e *oauth2.Error
		if errors.As(err, &e) && e.Code() == "temporarily_unavailable" {
			return []string{post.ID + " check: temporarily unavailable"}, nil
		}
		return nil, err
	}

	decision := func(allowed bool) string {
		if allowed {
			return "allowed"
		}
		return "denied"
	}
	return []string{
		post.ID + " write: " + decision(answer.Results["posts:write"]),
		post.ID + " delete: " + decision(answer.Results["posts:delete"]),
	}, nil
}
```

With Go 1.26 or later, run the following commands in the extracted directory. The second runs offline. An HTTP transport checks the outgoing request and answers from `cases.json`.

```sh
GOWORK=off go mod download
GOWORK=off GOPROXY=off go run -mod=readonly .
```

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The first check allows writing and denies deletion. The second receives HTTP 503. Leave the post unchanged until a fresh check succeeds. A different resource or a missing permission is an error.

In your app, configure your tenant's HTTPS endpoint and use your own HTTP client. The SDK refuses redirects so the caller's token goes only to that endpoint. From v0.30.0, development servers on a loopback IP address can also use HTTP with `AllowLoopbackHTTP` set.

## Test the integration

`oauthtest/tenant` answers like a tenant in-process: discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission check and the organization endpoints. Seed users, clients and organizations, choose who signs in next, and run your app's tests with no network. See [Test your integration](testing.md#test-an-app-that-signs-in-with-udibo).

Before you go live, also check by hand that:

- An expired access token is refreshed and the session continues.
- Signing out ends the session, and a revoked session cannot be restored by a refresh already in flight.
- A user without a permission gets `403` from the routes that need it.

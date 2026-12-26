# External sign-in: Google, Apple, Microsoft, GitHub and any OpenID provider

Let users sign in to your app with an account they already have elsewhere. `external.Flow` runs the redirect to the provider and back, checks the answer, and hands you a verified `external.Profile`. It stores nothing: you keep one small value between the two requests, and you decide what the profile means for your accounts.

This builds on [Add login over your database](add-login.md). External sign-in is one more way for your sign-in page to find out who the user is.

## How the pieces fit

| Piece | Who writes it | What it does |
| --- | --- | --- |
| An `external.Provider` | The module | A connector: OpenID Connect, Google, Apple, Microsoft, GitHub, Discord, or plain OAuth 2.0 |
| `external.Flow` | The module | Builds the redirect, checks the callback, redeems the code |
| `external.Transient` | You keep it | The attempt's `state`, PKCE verifier and nonce, between the two requests |
| An identities table | You | Maps `(provider, subject)` to your users |
| Your session | You | Starts once you have resolved the profile to an account |

## Configure a provider

Register your app and its callback URL with the provider. For example, a Google callback might use `https://example.com/auth/google/callback`. Check which credentials the provider requires for the code exchange.

| Provider | Constructor |
| --- | --- |
| Any OpenID Connect provider, by its issuer | `external.NewOIDCProvider(external.OIDCOptions{...})` |
| Google | `external.NewGoogleProvider(external.GoogleOptions{...})` |
| Microsoft | `external.NewMicrosoftProvider(external.MicrosoftOptions{...})` |
| Sign in with Apple | `external.NewAppleProvider(external.AppleOptions{...})` |
| GitHub | `external.NewGitHubProvider(external.GitHubOptions{...})` |
| Discord | `external.NewDiscordProvider(external.DiscordOptions{...})` |
| Another plain OAuth 2.0 provider | `external.NewOAuth2Provider(external.OAuth2Options{...})` with its endpoints and a profile mapper |

The OpenID Connect provider reads the issuer's discovery document, verifies the ID token's signature, issuer, audience, expiry and nonce, and uses PKCE. Give each provider a distinct `ID`; the ID is how you key identities. Client secrets are `oauth2.Secret` values.

### Sign in with Microsoft

Choose who can sign in to your application in Microsoft’s global cloud.
National clouds are unsupported.

- `common` accepts work, school and personal accounts.
- `organizations` accepts work and school accounts only.
- A directory GUID such as `72f988bf-86f1-41af-91ab-2d7cd011db47` restricts
  sign-in to that Microsoft Entra directory.

In Microsoft Entra, open **App registrations** and choose supported account
types that match `Audience`. Register the exact callback URL (for example,
`https://example.com/auth/microsoft/callback`) as a **Web** redirect URI. Use
the application (client) ID and the client secret’s **value**. The secret ID
will not work. Store the value on the server and replace it before it expires.

With Go 1.26, run `go mod init example.org/signin` in an empty directory, then
`go get github.com/udibo/oauth2/go/identity/external@latest`. Copy the
[complete test file](../microsoft_example_test.go) and run `go test -v .`. The
example checks the provider ID, PKCE and nonce settings. It uses
disposable credentials and makes no network requests.

<!-- example: docs/microsoft_example_test.go/Example_microsoft -->
```go
func Example_microsoft() {
	secret, err := oauthcrypto.RandomToken(32)
	if err != nil {
		panic(err)
	}
	provider, err := external.NewMicrosoftProvider(external.MicrosoftOptions{
		Audience: "common", ClientID: "demo-web",
		ClientSecret: oauth2.MustSecret(secret), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	info := provider.Info()
	fmt.Println(info.ID, info.UsesPKCE, info.UsesNonce)
	// Output: microsoft true true
}
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `EmailVerified` stays false even when
`xms_edov` is true. A directory administrator can supply someone else’s
address. Domain verification does not prove control of that mailbox.

### Sign in with Apple

Your server signs a JWT with your Sign in with Apple private key. The connector sends that JWT to Apple as `client_secret` when it exchanges the authorization code. Keep the `.p8` key on your server.

Set the Team ID, Key ID, Services ID (`ClientID`) and private key in `external.AppleClientSecretOptions`. Embed those options in `external.AppleOptions` for `external.NewAppleProvider`.

With the default `name` and `email` scopes, the callback is a form POST. If Apple returns a name in the `user` field on first authorization, validate and save it then. Later sign-ins can omit this field.

## The two routes

Each provider needs a start route and a callback route. The start route keeps the transient in a sealed cookie and redirects. The callback route reads the cookie back, clears it, and finishes. This program runs both against a test provider:

Use `ExampleFlow` with the imports and helpers in [`docs/external_example_test.go`](../../docs/external_example_test.go).

<!-- example: docs/external_example_test.go/ExampleFlow -->
```go
// ExampleFlow signs a user in with an OpenID Connect provider. The start
// route seals the attempt's transient into a cookie value, and the callback
// opens it again.
func ExampleFlow() {
	ctx := context.Background()
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	const callback = "https://app.example/auth/corp/callback"
	provider := corpIdentityProvider(ctx, clock, callback)

	corp, err := external.NewOIDCProvider(external.OIDCOptions{
		ID: "corp", DisplayName: "Example Corp", Issuer: "https://issuer.example",
		ClientID: "app", ClientSecret: oauth2.MustSecret("app-secret"),
		Clock: clock, Transport: provider.HTTPClient.Transport,
	})
	if err != nil {
		panic(err)
	}
	cookieKey, err := oauthcrypto.DeriveSealKey([]byte("a 32-byte secret from your secret manager"), "external-sign-in")
	if err != nil {
		panic(err)
	}
	flow, err := external.NewFlow(external.Options{Provider: corp, Clock: clock})
	if err != nil {
		panic(err)
	}

	// GET /auth/corp: set the cookie (HttpOnly, Secure, SameSite=Lax, scoped
	// to the callback, Max-Age 600) and redirect to started.URL.
	started, err := flow.Start(ctx, external.StartOptions{RedirectURI: callback})
	if err != nil {
		panic(err)
	}
	cookie, err := cookieKey.SealJSON(started.Transient.Stored())
	if err != nil {
		panic(err)
	}

	// The provider signs the user in and redirects back to the callback.
	approval, err := provider.Authorize(ctx, started.URL, nil)
	if err != nil {
		panic(err)
	}
	approval.Body.Close()
	back, err := url.Parse(approval.Header.Get("Location"))
	if err != nil {
		panic(err)
	}

	// GET /auth/corp/callback: clear the cookie first, then open it and finish.
	opened, err := cookieKey.OpenJSON(cookie)
	if err != nil {
		panic(err)
	}
	var stored external.StoredTransient
	if err := json.Unmarshal(opened, &stored); err != nil {
		panic(err)
	}
	transient, err := stored.Restore()
	if err != nil {
		panic(err)
	}
	profile, err := flow.Finish(ctx, back.Query(), transient)
	if err != nil {
		panic(err)
	}
	fmt.Println(profile.Provider, profile.Subject)
	// Output: corp alex
}
```

`Finish` checks that the transient belongs to this provider and is younger than ten minutes (`Options.MaxTransientAge`). It compares the callback's `state`, rejects an `iss` that is not the provider's (RFC 9207), and redeems the code with the PKCE verifier. The transient's stored form holds the verifier as plain text, so only ever write it sealed.

## Keep the transient safe

The transient is not a credential, but it is the defense against someone completing a sign-in in your user's browser, so treat its cookie like one:

- **Sealed.** `oauthcrypto.SealKey.SealJSON` encrypts and authenticates it under a key derived with `oauthcrypto.DeriveSealKey` from a secret you keep in your secret manager.
- **`HttpOnly`, `Secure`, and scoped** to the callback path. Use `SameSite=Lax`: the provider redirects back with a top-level GET, which `Strict` would drop.
- **Short-lived,** with a `Max-Age` no longer than the flow's ten minutes.
- **One use.** Clear it at the top of the callback, before any branch can return.

## Resolve the profile to an account

`external.Profile` carries `Provider`, `Subject`, `Email`, `EmailVerified`, display fields, and the provider's `Raw` claims. Two rules decide what to do with it.

**Key identities by `(Provider, Subject)`, never by email.** `Subject` is the provider's stable ID for the user. Email addresses change and get reassigned, and from a provider you don't control they are just a string it chose to send. Keep a separate identities table with a unique constraint on `(provider, subject)`, so one user can hold several sign-in methods.

**Treat `EmailVerified: false` as untrusted.** It is `true` only when the provider positively said the address is verified.

That gives three cases:

1. The `(provider, subject)` pair is already in your identities table: sign in that user.
2. No identity, and no user with that email: create the user and the identity, if you allow sign-up this way.
3. No identity, but a user with that email exists: link automatically only when the provider verified the email **and** your user's email is verified. Otherwise refuse, and ask the user to sign in with their existing method and connect the provider from their account settings.

Linking on an unverified address, on either side, hands the account to anyone who can make a provider claim the victim's email. Also notify the account owner whenever a sign-in method is attached, and start user-initiated linking from a same-origin `POST`, not a `GET`.

A resolved user has passed the first factor. Put them through your MFA gate before the session starts (see [Add MFA](add-mfa.md)).

### What should a frontend read after sign-in?

Once your server creates a session, redirect the browser to an
application page. Let the frontend request a small account summary
from the same origin. Keep the external provider's tokens and raw
profile out of the redirect and the response.

If you use the separate `bff.Handler` for an OAuth client, see
[how a browser checks its session](add-sign-in.md#how-does-a-react-app-get-the-signed-in-user-from-go).
The external sign-in flow here does not create a BFF session by itself.

## Trust only configured providers

Configure providers in code or deployment settings. Never let a request choose an issuer, a profile endpoint or the linking rule.

## When it goes wrong

Every failure is an `*external.Error`. Its `Code` says whose problem it is:

- `Configuration`: a deployment bug, such as a bad issuer, failed discovery, or a callback routed to the wrong provider's flow. Alert an operator; retrying won't help.
- `ProviderError`, `InvalidCallback`, `StateMismatch`, `TransientExpired`, `NonceMismatch`: this attempt failed. Log the message on the server and show the user one plain "something went wrong, try again".

Don't show the provider's error text to the user. A user pressing Cancel (`access_denied`) and a wrong redirect registration both arrive as `ProviderError`, and only one of them is the user's business.

## Before going live

- Register exact callback URLs with each provider.
- Seal the transient cookie, scope it to the callback, and clear it on use.
- Key identities by `(provider, subject)` under a unique constraint.
- Link accounts only on verified emails on both sides.
- Send external sign-ins through your MFA gate.

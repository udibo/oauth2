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
`xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
[can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
A verified domain does not prove control of that mailbox.

### Sign in with Apple

Your server signs a JWT with your Sign in with Apple private key. The connector sends that JWT to Apple as `client_secret` when it exchanges the authorization code. Keep the `.p8` key on your server.

Set the Team ID, Key ID, Services ID (`ClientID`) and private key in `external.AppleClientSecretOptions`. Embed those options in `external.AppleOptions` for `external.NewAppleProvider`.

With the default `name` and `email` scopes, the callback is a form POST. If Apple returns a name in the `user` field on first authorization, validate and save it then. Later sign-ins can omit this field.

## Check the provider settings

Register the exact callback URL you pass to the connector, including the path
and trailing slash. Leave out any fragment. The connector refuses a callback URL
with a `#`, even at the very end. Write a hash inside a query value as `%23`.
Use separate development credentials. Keep secrets on the
server. Give each provider its own callback and bind single-use state to the
browser. Discord, Google, GitHub, Microsoft and generic OpenID Connect use S256 PKCE.

**[Google](https://developers.google.com/identity/openid-connect/openid-connect).**
In Google Cloud create a Web application OAuth client and add the authorized
redirect URI. Supply the client ID and secret. The preset discovers endpoints
from `https://accounts.google.com` and requests `openid email profile`. Key on
`sub`. For Workspace restrictions check the validated `hd` claim against your
allowlist. The email suffix and a login hint cannot establish membership.
[Google warns](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
that even a verified third-party address outside Gmail and Workspace may have
changed hands. Require fresh proof before linking such an address.

**[GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).**
Open Settings → Developer settings → OAuth Apps → New OAuth App. Register
up to 10 callback URLs. Use the ID and secret with the
[authorization code flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).
Keep `read:user` and `user:email`. The subject is the user ID, independent of
login changes. The preset prefers the primary [email](https://docs.github.com/en/rest/users/emails),
then a verified address, then the first available one. Only the chosen entry’s
verification counts. A public profile fallback is unverified. Email can be absent.

GitHub user tokens can expire after eight hours, and new GitHub apps can’t turn
that off from January 5, 2027. The preset reads the profile once during the
callback, then discards the access and refresh tokens, so sign-in never needs to
refresh them. Your app’s session has its own lifetime and doesn’t end when
GitHub’s token does.

GitHub.com rejects callback URLs with a fragment from February 1, 2027. If yours
has one, register the URL without it, then change the URL your app sends.

**[Apple](https://developer.apple.com/help/account/configure-app-capabilities/configure-sign-in-with-apple-for-the-web/).**
Associate a Services ID (web client ID) with a primary App ID enabled for
Sign in with Apple. Register the domain and HTTPS return URL. Apple excludes
localhost, IP addresses and fragments. Keep the Team ID, Key ID and
[one-time download](https://developer.apple.com/help/account/keys/create-a-private-key/)
of the `.p8` key on the server. The connector needs a P-256 key in PKCS#8
PEM form. Use a separate signing configuration per Services ID. The [ES256 client secret](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret)
goes in the token request body and lasts at most six months.
With `name` or `email`, accept a size-limited form POST. Read code and state
from the body, preserve duplicates and use a `Secure; HttpOnly; SameSite=None`
transaction cookie. Keep state and nonce checks enabled. Apple uses no PKCE
in this preset. Check a supplied callback `iss` against `https://appleid.apple.com`.
Validate and save the [first authorization’s name](https://developer.apple.com/documentation/signinwithapple/configuring-your-webpage-for-sign-in-with-apple)
from `user` after the callback succeeds. Later ID tokens cannot recover it.
[Apple relay addresses](https://developer.apple.com/news/?id=1ptvdtcm) can end in
`@private.icloud.com` or `@privaterelay.appleid.com`. Use the profile’s verification flag. Users can stop
forwarding. [Register sending domains](https://developer.apple.com/help/account/configure-app-capabilities/configure-private-email-relay-service/)
and authenticate mail with SPF or DKIM.

**[Discord](https://docs.discord.com/developers/topics/oauth2).**
Register the OAuth2 redirect in the Developer Portal and supply the client ID
and secret. The preset uses fixed endpoints and [GET /users/@me](https://docs.discord.com/developers/resources/user)
with `identify` for the stable user ID and `email` for an optional address
and its `verified` flag. Display names can change.

Discord sign-in failed from October 14, 2026, when Discord began sending
the callback issuer. Version 0.24.1 fixes it. Use `external.NewDiscordProvider`
and pass the complete callback
to the flow, including `iss`. The preset requires [Discord’s exact issuer](https://docs.discord.com/developers/topics/oauth2#issuer-identification)
`https://discord.com` before it exchanges the code. It binds the code to the
attempt with S256 PKCE. Keep codes out of logs and referrers.

**[Generic OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html).**
Configure a trusted HTTPS issuer, distinct provider ID, client ID and the
secret for a confidential client. Request `openid` and add `profile email`
as needed. Pin the exact [discovery issuer](https://openid.net/specs/openid-connect-discovery-1_0.html)
and share the discovery cache when rebuilding connectors. Never take endpoints
from request data. Reject insecure endpoints and redirects. Check callback
[`iss`](https://www.rfc-editor.org/rfc/rfc9207.html) before exchange and require it
when advertised. Require a signed ID token (RS256 or ES256) and verify it
against the issuer’s keys. Keep issuer, audience, authorized party, nonce and
time checks enabled. The default clock tolerance is 120 seconds. Keep the
`at_hash` check when the claim is present. Require the same `sub` in UserInfo and the
ID token. Never transfer verification to an address from another source.

**How the client secret is sent.** `external.NewOAuth2Provider` puts the
client ID and secret in the token request body. For a provider that reads them
only from an HTTP Basic header, set `TokenEndpointAuthMethod:
oauth2.AuthClientSecretBasic`. `external.NewOIDCProvider` starts from Basic and
takes the same choice through `TokenEndpointAuthMethod`, for a provider that
accepts only the body. The configuration is refused when the method has no
secret to send.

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

### Try two callbacks

Pass profiles only from trusted connectors. Allow automatic linking only when
you trust the issuer to verify ownership of this particular mailbox.
Assign each issuer a permanent, unique provider ID. Disable automatic linking
for other sources, even when they report a verified email. Ignore raw flags.

A positive ID selects an account.
On `0`, stop and ask the owner to sign in the existing way. Never start a
session or attach a method on that path. Finish required MFA before sign-in.

The example starts with verified account 1 and unverified account 2.
A Microsoft address matching account 1 cannot select it. Two first sign-ins
without an email share new account 3. When the same identity later supplies
account 1’s address, its existing link still wins.

One shared lock protects both the lookup and the write in this single-process example.
In production, commit account creation and identity insertion in one
transaction with unique keys for the provider and subject pair and for
nonempty email addresses. On a conflict roll back and retry the whole lookup.
Use your account store’s email comparison rules. Never use an unverified
address for recovery.

Import `encoding/json`, `sync`, `testing` and `github.com/udibo/oauth2/go/identity/external` in a Go test file and run `go test`.

<!-- example: docs/resolve_test.go/TestResolveProfile -->
```go
func TestResolveProfile(t *testing.T) {
	type key struct{ provider, subject string }
	type account struct {
		id       int
		verified bool
	}
	var mu sync.Mutex
	links := make(map[key]int)
	accounts := map[string]account{"owner@example.org": {1, true}, "pending@example.org": {2, false}}
	nextID := 3
	resolve := func(p external.Profile) int {
		k := key{p.Provider, p.Subject}
		mu.Lock()
		defer mu.Unlock()
		if user, ok := links[k]; ok {
			return user
		}
		a, found := accounts[p.Email]
		if found {
			if !p.EmailVerified || !a.verified {
				return 0
			}
		} else {
			a = account{nextID, p.EmailVerified}
			nextID++
			if p.Email != "" {
				accounts[p.Email] = a
			}
		}
		links[k] = a.id
		return a.id
	}
	ms := external.Profile{Provider: "microsoft", Subject: "tenant:object", Email: "owner@example.org",
		Raw: map[string]json.RawMessage{"xms_edov": []byte("true"), "email_verified": []byte("true")}}
	trusted := external.Profile{Provider: "google", Subject: ms.Subject, Email: "pending@example.org", EmailVerified: true}
	if resolve(ms) != 0 || resolve(trusted) != 0 {
		t.Fatal("unverified link")
	}
	trusted.Email = ms.Email
	if resolve(trusted) != 1 || resolve(ms) != 0 {
		t.Fatal("provider mismatch")
	}
	first := ms
	first.Email = ""
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- resolve(first) }()
	}
	a, b := <-results, <-results
	if a != 3 || b != a || resolve(ms) != a {
		t.Fatal("lost identity")
	}
	ms.Subject = "other"
	if resolve(ms) != 0 {
		t.Fatal("subject mismatch")
	}
}
```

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

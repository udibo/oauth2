# Add passkeys

Passkeys (WebAuthn) let users sign in with a key their device holds, unlocked by a fingerprint, face or PIN. They cannot be phished: the browser signs only for the site the passkey was made for. The `identity/passkey` package runs the registration and sign-in ceremonies over stores you own, and leaves sessions and account policy to you.

This builds on [Add login over your database](add-login.md). Passkeys work as the only sign-in, beside a password, or as a second factor.

## What the package decides for you

- Every passkey is discoverable, so the browser can offer it without a username first.
- Attestation is never requested. A statement an authenticator volunteers is checked for shape and ignored; you cannot learn the device make, and you don't need it.
- User verification (PIN or biometric) is asked for and reported, but not required by default. `UserVerification: passkey.VerificationRequired` refuses a key that did not verify the user; use it when a passkey is the only factor.
- Each challenge is single use and expires after five minutes (`TTL`).
- At most 25 passkeys per user (`Limit`).

## How the pieces fit

| Piece | Who writes it | What it does |
| --- | --- | --- |
| `passkey.Options` | You | Your RP ID and the origins a response may come from |
| `passkey.Store` | You | Keeps each user's passkeys |
| `passkey.ChallengeStore` | You | Holds each ceremony's challenge until it finishes |
| `passkey.Service` | The module | Builds the browser options, verifies responses, records each use |
| `Service.Handler` | The module | Optional POST routes for both ceremonies |
| Browser code | You | Calls `navigator.credentials.create()` and `.get()` with the options |

## Choose the relying party

The RP ID is the host your passkeys are bound to, such as `example.com` or `login.example.com`. It is permanent: changing it orphans every passkey. Configure it; never read it from a request's `Host` header. List every origin your sign-in pages run on. A response from any other origin is refused, and that check is what stops phishing.

Use `newPasskeys` with the imports and helpers in [`docs/passkey_example_test.go`](../../docs/passkey_example_test.go).

<!-- example: docs/passkey_example_test.go/newPasskeys -->
```go
// newPasskeys is the relying party for https://auth.example.com. Production
// keeps credentials and ceremonies in your database.
func newPasskeys(store *passkey.MemoryStore) (*passkey.Service, error) {
	return passkey.New(passkey.Options{
		RPID:             "example.com",
		Name:             "Example",
		Origins:          []string{"https://auth.example.com"},
		UserVerification: passkey.VerificationRequired,
		Store:            store,
		Challenges:       store,
		Clock:            time.Now,
	})
}
```

An RP ID of `example.com` lets passkeys work on its subdomains too; list each subdomain's origin. A ceremony inside an iframe on another site is refused unless you name that site in `TopOrigins`.

To sign in on a domain outside the RP ID, such as a customer's own domain, list its origin in `RelatedOrigins` and serve the same origins in the `origins` array of `https://{rpId}/.well-known/webauthn`. Browsers fetch that file before they allow the ceremony, and a related origin must still be https (or http on `localhost` or a `*.localhost` host).

## Implement the stores

`passkey.NewMemoryStore` is for development and tests and serves as both stores. In production, implement `passkey.Store` over your database and `passkey.ChallengeStore` over a store with expiry, such as Redis. These operations must be atomic:

- `Add` inserts only if the credential ID is new and the user is under the limit, in one statement or transaction.
- `RecordUse` updates the sign count only while it still equals the count the service read, and answers `false` when the passkey is gone, so a removed passkey cannot finish one last sign-in.
- `ChallengeStore.Take` removes and returns the challenge in one step (`GETDEL`), so a challenge is spent once.

Prove both with `contracttest.Passkeys`.

## Register and sign in

Each ceremony has a start and a finish. The start answers a `passkey.Ceremony`: options for the browser and an ID. Bind the ceremony to the browser with the session argument (an opaque value from an `HttpOnly` cookie or your server session) and pass the same value to the finish. This example plays the browser with the software authenticator from `oauthtest`, so it runs as written:

Use `ExampleService_BeginRegistration` with the imports and helpers in [`docs/passkey_example_test.go`](../../docs/passkey_example_test.go).

<!-- example: docs/passkey_example_test.go/ExampleService_BeginRegistration -->
```go
// ExampleService_BeginRegistration registers a passkey for a signed-in user,
// then signs in with it from the account picker.
func ExampleService_BeginRegistration() {
	ctx := context.Background()
	store, err := passkey.NewMemoryStore(time.Now)
	if err != nil {
		panic(err)
	}
	passkeys, err := newPasskeys(store)
	if err != nil {
		panic(err)
	}
	// Stands in for the browser and its authenticator.
	device, err := oauthtest.NewPasskeyAuthenticator(oauthtest.PasskeyAuthenticatorOptions{Origin: "https://auth.example.com"})
	if err != nil {
		panic(err)
	}

	ceremony, err := passkeys.BeginRegistration(ctx, "browser-1", passkey.User{ID: "user-1", Name: "ada@example.com"})
	if err != nil {
		panic(err)
	}
	reply, err := device.Register(ctx, ceremony)
	if err != nil {
		panic(err)
	}
	added, err := passkeys.FinishRegistration(ctx, ceremony.ID, "browser-1", "user-1", "Laptop", reply)
	if err != nil {
		panic(err)
	}

	// Later: an empty user lets the browser offer every passkey it holds.
	ceremony, err = passkeys.BeginAuthentication(ctx, "browser-2", "")
	if err != nil {
		panic(err)
	}
	assertion, err := device.Authenticate(ctx, ceremony, added.CredentialID)
	if err != nil {
		panic(err)
	}
	signedIn, err := passkeys.FinishAuthentication(ctx, ceremony.ID, "browser-2", "", assertion)
	if err != nil {
		panic(err)
	}
	fmt.Println(signedIn.UserID, signedIn.UserVerified)
	// Output: user-1 true
}
```

Call `BeginRegistration` only for a user who has just proved who they are: right after sign-up, or behind a fresh sign-in. Adding a passkey to a hijacked session gives the attacker a permanent way in. The user ID is the passkey's user handle, so keep personal data out of it.

`FinishAuthentication` never starts a session. Like a password, a verified passkey only tells you who this is: the account checks, the MFA gate and the session are yours. On a refusal, tell the user only that the passkey did not work, and keep the error for your logs.

## Serve the ceremonies over HTTP

`Service.Handler` serves `POST /register/start`, `/register/finish`, `/authenticate/start` and `/authenticate/finish`. It checks the `Origin` header against your origins and leaves the session to two callbacks:

Use `passkeyRoutes` with the imports and helpers in [`docs/passkey_example_test.go`](../../docs/passkey_example_test.go).

<!-- example: docs/passkey_example_test.go/passkeyRoutes -->
```go
// passkeyRoutes mounts the four ceremony routes under /passkeys/. Session
// reads your session. Registration needs a signed-in user, and the handler
// answers 401 without one; authentication needs only a binding to this
// browser.
func passkeyRoutes(passkeys *passkey.Service, session func(*http.Request) (binding, userID string), signIn func(http.ResponseWriter, *http.Request, string)) (http.Handler, error) {
	routes, err := passkeys.Handler(passkey.HandlerOptions{
		Session: func(_ context.Context, r *http.Request, _ bool) (passkey.BrowserSession, error) {
			binding, userID := session(r)
			return passkey.BrowserSession{Binding: binding, User: passkey.User{ID: userID, Name: userID}}, nil
		},
		Authenticated: func(w http.ResponseWriter, r *http.Request, v passkey.Verification) {
			signIn(w, r, v.UserID)
		},
	})
	if err != nil {
		return nil, err
	}
	return http.StripPrefix("/passkeys", routes), nil
}
```

Throttle anonymous sign-ins with `Limiter` on the service and `AnonymousRateKey` on the handler, keyed per client such as by IP address. Credential IDs are never used as keys, since anyone can make one up.

With a discoverable passkey, the browser can offer it in the username field's autofill. Start an authentication with no user when the sign-in page loads, call `navigator.credentials.get()` with `mediation: "conditional"` and the options, and add `autocomplete="username webauthn"` to the field.

## Signing algorithms

The default is Ed25519, ES256 and RS256, which every current authenticator supports. `Algorithms` changes the list, for example to put ML-DSA first as authenticators adopt it (Go 1.27 or later). Removing an algorithm locks out users whose passkeys use it, so only add to the list once passkeys exist.

## Use a passkey as the second factor

After the first factor, start the authentication for that user (`BeginAuthentication` with their ID) and finish it with the same ID. Only that user's passkeys are offered, and anyone else's passkey is refused. A user with no passkey for this relying party gets `passkey.ErrNotRegistered` (an `identity.AccountError` with code `passkey_not_registered`), so offer another second factor instead. The pending sign-in rules from [Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path) apply: no session until the second factor passes.

## Let users manage their passkeys

`List`, `Rename` and `Remove` back a "your passkeys" page. Each takes the signed-in user's ID and refuses a passkey that isn't theirs. Put removal behind a fresh sign-in, and refuse it yourself when it would leave the account with no way to sign in. `Credential` carries each passkey's name, creation and last-used time, and whether it is backed up (synced between devices).

## Say how the user signed in

Report the passkey in the token's authentication context: `AMR` of `"pop"` (proof of possession), plus `"mfa"` when `UserVerified` is true or the passkey followed a factor of another kind. Don't claim `"hwk"`: without attestation you cannot tell a hardware-bound key from a synced one. See [Add MFA](add-mfa.md#say-how-the-user-signed-in).

## Test it

`oauthtest.NewPasskeyAuthenticator` creates real keys and signs real responses, as above, so route tests can register and sign in without a browser. Its options can make a key that does not verify the user, a synced passkey, or a key on another origin, to test refusals.

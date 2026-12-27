# Add login over your database

The SQLite examples use cgo and the shared [account store](../accounts_test.go).
With a C compiler installed and cgo enabled, follow the [quick start](../quickstart.md)
and run `go test -mod=mod -run Example -v github.com/udibo/oauth2/go/docs`
to include the store and its helpers.

When you host your own authorization server, its `/authorize` endpoint needs somewhere for users to sign in. The `identity` package supplies that flow over a user table you already have: sign-up, password sign-in, password reset, email verification and account unlock. You keep your users, your pages and your sessions.

This guide builds the password flows. MFA, passkeys, email codes and sign-in links, external providers and imported password hashes add to the same service. Each has its own guide, listed at the end.

## How the pieces fit

| Piece | Who writes it | What it does |
| --- | --- | --- |
| `identity.UserStore` | You | Reads and writes users and password credentials in your database |
| `identity.Service` | The module | Runs each flow: hashing, timing, throttling, single-use links, events |
| `identity.TokenFlow` | The module | Mints the single-use reset and verification links, stored hashed |
| `MailOptions.Deliver` | You | Sends the links through your email provider |
| `identity.NewHandler` | The module | Optional HTTP routes for the password flows |
| Your session | You | Starts after a successful sign-in; the module never sets cookies |
| `AuthorizationCodeGrant.Approve` | You | Tells `/authorize` who is signed in, from your session |

The service never decides how you keep a session. A successful sign-in returns your user's ID, and your code signs them in however your app already does.

## Implement `identity.UserStore` over your database

The store is the one piece with real obligations. The three that matter most are:

- `ReplaceCredential` is a compare-and-set. Sign-in uses it to rehash a password under a newer work factor without overwriting a reset that happened at the same moment, so compare and write in one statement.
- `ResetCredential` replaces the credential, drops any imported hash and revokes the user's sessions in one transaction, and answers how many sessions it revoked.
- `MarkEmailVerified` updates only while the address still matches, so a link mailed to an old address cannot verify a new one.

Normalize emails and usernames the same way when you write and when you look up. Validate the sign-up form's own fields in your handler before calling the service. This store keeps users in SQL:

Use `accounts` with the imports and helpers in [`docs/accounts_test.go`](../../docs/accounts_test.go).

<!-- example: docs/accounts_test.go/accounts -->
```go
// accounts keeps users in SQL. It implements identity.UserStore for the
// password flows and identity.ImportedCredentials for migrated hashes.
type accounts struct{ db *sql.DB }
```

Use `ReplaceCredential` with the imports and helpers in [`docs/accounts_test.go`](../../docs/accounts_test.go).

<!-- example: docs/accounts_test.go/ReplaceCredential -->
```go
// ReplaceCredential is a compare-and-set in one statement, so a rehash at
// sign-in never overwrites a password reset that happened at the same moment.
func (s accounts) ReplaceCredential(ctx context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	var previous *string
	if expected != nil {
		encoded, err := json.Marshal(expected)
		if err != nil {
			return false, err
		}
		previous = new(string(encoded))
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE users SET credential = ? WHERE id = ? AND credential IS ? AND (? IS NULL OR legacy = ?)",
		string(encoded), id, previous, imported, imported)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}
```

Use `ResetCredential` with the imports and helpers in [`docs/accounts_test.go`](../../docs/accounts_test.go).

<!-- example: docs/accounts_test.go/ResetCredential -->
```go
// ResetCredential sets the new password, drops any imported hash and signs
// the user out everywhere, in one transaction.
func (s accounts) ResetCredential(ctx context.Context, id string, c identity.PasswordCredential) (int, error) {
	encoded, err := json.Marshal(c)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET credential = ?, legacy = NULL WHERE id = ?", string(encoded), id); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", id)
	if err != nil {
		return 0, err
	}
	revoked, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(revoked), tx.Commit()
}
```

Use `MarkEmailVerified` with the imports and helpers in [`docs/accounts_test.go`](../../docs/accounts_test.go).

<!-- example: docs/accounts_test.go/MarkEmailVerified -->
```go
// MarkEmailVerified updates only while the address still matches, so a link
// mailed to an old address cannot verify a new one.
func (s accounts) MarkEmailVerified(ctx context.Context, id string, issuedFor *string) error {
	var email *string
	if issuedFor != nil {
		email = new(normalizeEmail(*issuedFor))
	}
	_, err := s.db.ExecContext(ctx, "UPDATE users SET email_verified = 1 WHERE id = ? AND (? IS NULL OR email = ?)", id, email, email)
	return err
}
```

The full store, with the lookups and the imported-hash methods, is in [`docs/accounts_test.go`](../accounts_test.go). `FindByIdentifier` is what the sign-in form's identifier goes to. Accept a username or phone number there too if your users sign in with one.

Prove your store with `contracttest.IdentityUsers` before you rely on it. It runs the races above against your database, including a failure injected at each write of the reset transaction. `TestAccountsPassTheUserStoreContract` in the same file runs it against this store.

## Build the service and run the flows

Use `newIdentityService` with the imports and helpers in [`docs/login_example_test.go`](../../docs/login_example_test.go).

<!-- example: docs/login_example_test.go/newIdentityService -->
```go
// newIdentityService builds the password flows over the accounts table. The
// mail hook stands in for your email provider and keeps the last message.
func newIdentityService(users accounts, outbox *identity.DeliveryMessage) (*identity.Service[signUpForm, account], error) {
	return identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users:    users,
		Clock:    time.Now,
		Imported: users,
		Mail: &identity.MailOptions{
			BaseURL: "https://auth.example.com",
			Tokens:  identity.TokenFlow{Store: identity.NewMemoryTokenFlowStore(), Clock: time.Now},
			Deliver: func(_ context.Context, message identity.DeliveryMessage) error {
				*outbox = message
				return nil
			},
		},
	})
}
```

Use `ExampleService` with the imports and helpers in [`docs/login_example_test.go`](../../docs/login_example_test.go).

<!-- example: docs/login_example_test.go/ExampleService -->
```go
// ExampleService signs a user up, signs them in, and resets their password
// through the emailed link.
func ExampleService() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "accounts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	users, err := openAccounts(filepath.Join(dir, "users.db"))
	if err != nil {
		panic(err)
	}
	defer users.db.Close()
	var outbox identity.DeliveryMessage
	accountsService, err := newIdentityService(users, &outbox)
	if err != nil {
		panic(err)
	}

	id, err := accountsService.SignUp(ctx, "correct horse battery staple", signUpForm{Email: "ada@example.com"})
	if err != nil {
		panic(err)
	}
	signedIn, err := accountsService.SignIn(ctx, "ada@example.com", "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	fmt.Println("signed in:", signedIn == id)

	// A wrong password answers an empty ID after the refusal floor.
	refused, err := accountsService.SignIn(ctx, "ada@example.com", "wrong password")
	if err != nil {
		panic(err)
	}
	fmt.Println("refused:", refused == "")

	// The reset link carries a single-use token, stored only as a hash.
	if err := accountsService.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		panic(err)
	}
	fmt.Println("mailed:", outbox.To, outbox.Purpose)
	reset, err := accountsService.ResetPassword(ctx, outbox.Token.Expose(), "a brand new passphrase")
	if err != nil {
		panic(err)
	}
	again, err := accountsService.ResetPassword(ctx, outbox.Token.Expose(), "yet another passphrase")
	if err != nil {
		panic(err)
	}
	fmt.Println("reset:", reset != "", "reused:", again != "")
	// Output:
	// signed in: true
	// refused: true
	// mailed: ada@example.com password-reset
	// reset: true reused: false
}
```

What the service does for you:

- **Hashing.** Passwords are hashed with PBKDF2-SHA-256 at the current work factor (`PBKDF2PasswordHasher`), and rehashed at sign-in when the stored one is older. Set `Passwords` to use another `PasswordHasher`.
- **Timing.** A refused sign-in, and every reset, sign-in link and sign-in code request, takes at least `FailedSignInFloor` (250 ms by default), whether or not the account exists. An unknown address gets the same answer as a known one.
- **Single-use links.** Reset and verification tokens are stored as hashes, expire (an hour for a reset by default), and are consumed once. A completed reset signs the user out everywhere through `ResetCredential`.
- **Password policy.** `Policy` checks new passwords at sign-up and reset.

## Mount the routes

`identity.NewHandler` serves the password flows as JSON routes: `/signup`, `/signin`, `/password/reset-request`, `/password/reset` and `/email/verify`. It takes a `PasswordAccounts`, which an `identity.Service` whose profile type is `map[string]json.RawMessage` satisfies. Set:

- `Origin` to the public origin of these routes. Requests from other origins are refused.
- `Authenticated` to start or rotate your session after a sign-in or sign-up. It is the only place the handler touches your session.
- `SessionUserID` to read the signed-in user, which email verification needs.
- `RateLimit` to throttle by network key before the handler reads credentials.

Errors reach the browser only as recognized codes such as `invalid_credentials`, `rate_limited` or `weak_password`, never as your store's error text.

## Connect it to `/authorize`

The authorization server asks you who is signed in through `AuthorizationCodeGrant.Approve`. Read your session there. With no signed-in user, redirect the browser to your sign-in page and return to the authorization request afterwards, as [Host an authorization server](host-an-authorization-server.md) shows.

## Slow down guessing

None of these is on by default: without `SignInLimiter` (or `RateLimiter`) and `Lockout`, the service puts no limit on password guesses. Configure both before sign-in is reachable from the internet.

- `SignInLimiter` (or `RateLimiter` for every flow) counts attempts per identifier: ten per fifteen minutes by default. Use a `RateLimitStore` that every instance shares when you run more than one.
- `Lockout` takes an `identity.DefaultAccountLockout` over a `LockoutStore`. It locks an account after ten failures by default, and `RequestAccountUnlock` mails the owner a link to unlock it early.
- `LogOnly` records throttling and lockout decisions without enforcing them, so you can tune limits against real traffic first.

## Watch it: events

`OnEvent` receives an `IdentityEvent` for each outcome, such as `sign_in.succeeded`, `sign_in.failed` (with a `Reason`), `sign_in.rate_limited`, `lockout`, `password.upgraded` and `delivery.failed`. Send them to your logs or metrics. A panic in the hook is recovered, because the account change it reports has already happened.

## Before going live

- Run `contracttest.IdentityUsers` against your real store.
- Share rate-limit and lockout stores between instances.
- Send email from a hook that hands off and returns within the refusal floor.
- Serve the routes over HTTPS from one origin, and set `Origin` to it.
- Rotate the session in `Authenticated`, so a session ID set before sign-in is never reused.

## Next

- [Add MFA](add-mfa.md)
- [Add passkeys](add-passkeys.md)
- [Passwordless sign-in](passwordless.md)
- [External sign-in](social-sign-in.md)
- [Migrate existing passwords](migrate-passwords.md)

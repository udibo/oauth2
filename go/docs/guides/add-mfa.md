# Add MFA

Add a second factor to an app that hosts its own sign-in: authenticator-app codes (TOTP, RFC 6238) and single-use recovery codes. `identity.MFAService` runs enrollment and verification over a store you own. Your sign-in flow decides when to ask for a code.

This builds on [Add login over your database](add-login.md). For passkeys, see [Add passkeys](add-passkeys.md).

## How the pieces fit

| Piece | Who writes it | What it does |
| --- | --- | --- |
| `identity.EnrollmentStore` | You | Keeps each user's TOTP secret, replay guard and recovery-code hashes |
| `identity.MFAService` | The module | Enrollment, verification, replay refusal, recovery codes, throttling |
| A pending sign-in | You | Holds "passed the password, owes a code" between two requests |
| Your session | You | Starts only after the code verifies |

## Implement the store

`identity.NewMemoryMFAStore` is for development and tests. In production, implement `identity.EnrollmentStore` over your database. Each method is one transaction, and these are the concurrency guards:

- `ConfirmMFA` activates the pending secret only while it is still the one being confirmed, so two enrollments racing each other cannot mix.
- `AdvanceTOTP` stores a code's time step only when it is newer than the stored one (`UPDATE ... SET last_step = ? WHERE user_id = ? AND secret = ? AND last_step < ?`). This is what refuses a replayed code.
- `SpendRecoveryHash` deletes one hash and reports whether it existed (`DELETE ... RETURNING`), so a recovery code works once even when two requests race.

TOTP secrets are symmetric keys, so encrypt them at rest. Run `contracttest.MFAEnrollment` against your store (see [Test your integration](testing.md)).

## Build the service

Use `newMFAService` with the imports and helpers in [`docs/mfa_example_test.go`](../../docs/mfa_example_test.go).

<!-- example: docs/mfa_example_test.go/newMFAService -->
```go
// newMFAService throttles guesses to five per user per five minutes. Use a
// rate-limit store every instance shares in production.
func newMFAService(store identity.EnrollmentStore) (*identity.MFAService, error) {
	return identity.NewMFAService(identity.MFAOptions{
		Store: store,
		Clock: time.Now,
		Limiter: &identity.DefaultRateLimiter{
			Store:  identity.NewMemoryRateLimitStore(),
			Clock:  time.Now,
			Limit:  5,
			Window: 5 * time.Minute,
		},
	})
}
```

A six-digit code has a million values, so the service always throttles guesses per user. Without `Limiter` it counts 10 per user per 15 minutes in its own process memory. Confirmation attempts and verifications count together. Use a store shared by every instance in production.

## Enroll: start, then confirm

Enrollment takes two requests. `StartEnrollment` stores a pending secret. It answers what the enrollment screen shows: a provisioning URI to render as a QR code, and the secret as text for manual entry. The pending secret does nothing until `ConfirmEnrollment` sees a correct code from it, which proves the user's app has it. Confirmation activates the secret and answers the recovery codes. Show them exactly once; only their hashes are stored.

Use `ExampleMFAService` with the imports and helpers in [`docs/mfa_example_test.go`](../../docs/mfa_example_test.go).

<!-- example: docs/mfa_example_test.go/ExampleMFAService -->
```go
// ExampleMFAService enrolls an authenticator app, confirms it, and passes the
// sign-in challenge. The same code cannot be used twice.
func ExampleMFAService() {
	ctx := context.Background()
	mfa, err := newMFAService(identity.NewMemoryMFAStore())
	if err != nil {
		panic(err)
	}

	// Request 1: the enrollment screen renders the URI as a QR code.
	enrollment, err := mfa.StartEnrollment(ctx, "user-1", "Example", "ada@example.com")
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.HasPrefix(enrollment.ProvisioningURI.Expose(), "otpauth://totp/Example:"))

	// The user's authenticator app computes this from the QR code.
	secret, err := identity.DecodeTOTPSecret(enrollment.Secret.Expose())
	if err != nil {
		panic(err)
	}
	code, err := identity.TOTP{}.Code(secret, time.Now())
	if err != nil {
		panic(err)
	}

	// Request 2: the user types the code. Show the recovery codes once.
	confirmation, err := mfa.ConfirmEnrollment(ctx, "user-1", code)
	if err != nil {
		panic(err)
	}
	fmt.Println(confirmation.Confirmed, len(confirmation.RecoveryCodes))

	// At the next sign-in, after the password, the challenge owes a code.
	key, err := oauthcrypto.DeriveSealKey([]byte("a 32-byte or longer secret, from config"), "pending sign-in")
	if err != nil {
		panic(err)
	}
	cookie, err := beginChallenge(key, "user-1")
	if err != nil {
		panic(err)
	}
	userID, err := finishChallenge(ctx, mfa, key, cookie, code)
	if err != nil {
		panic(err)
	}
	fmt.Printf("replayed code signs in: %t\n", userID != "")
	// Output:
	// true
	// true 10
	// replayed code signs in: false
}
```

`Status` answers `MFANone`, `MFAPending` or `MFAActive`. When it is pending, show the same QR code again rather than minting a new secret. `StartEnrollment` refuses while a confirmed secret exists: replacing one takes `Disable` first, behind a fresh sign-in.

## The challenge: one gate for every sign-in path

`Verify` is the whole challenge API. What matters is where you call it.

**Put the gate before the session, not after it.** After the password (or a sign-in link, a code, or an external provider) the user has passed the first factor but is not signed in. Hold that state in a short-lived, single-use pending sign-in, such as a sealed `HttpOnly` cookie scoped to the challenge path with a server-side expiry. Start the session only after `Verify` succeeds. A session that exists before the code is a session an attacker can use.

Use `pendingSignIn` with the imports and helpers in [`docs/mfa_example_test.go`](../../docs/mfa_example_test.go).

<!-- example: docs/mfa_example_test.go/pendingSignIn -->
```go
// pendingSignIn is "passed the first factor, owes a code", sealed into a
// short-lived HttpOnly cookie scoped to the challenge path.
type pendingSignIn struct {
	UserID    string `json:"user_id"`
	ExpiresAt int64  `json:"expires_at"`
}
```

Use `beginChallenge` with the imports and helpers in [`docs/mfa_example_test.go`](../../docs/mfa_example_test.go).

<!-- example: docs/mfa_example_test.go/beginChallenge -->
```go
// beginChallenge runs after the first factor and answers the cookie value.
func beginChallenge(key *oauthcrypto.SealKey, userID string) (string, error) {
	return key.SealJSON(pendingSignIn{UserID: userID, ExpiresAt: time.Now().Add(5 * time.Minute).Unix()})
}
```

Use `finishChallenge` with the imports and helpers in [`docs/mfa_example_test.go`](../../docs/mfa_example_test.go).

<!-- example: docs/mfa_example_test.go/finishChallenge -->
```go
// finishChallenge is the challenge form's handler. It answers the user to
// start a session for, or "" when the cookie or the code is not good.
func finishChallenge(ctx context.Context, mfa *identity.MFAService, key *oauthcrypto.SealKey, cookie, code string) (string, error) {
	raw, err := key.OpenJSON(cookie)
	if err != nil {
		return "", nil
	}
	var pending pendingSignIn
	if json.Unmarshal(raw, &pending) != nil || pending.ExpiresAt < time.Now().Unix() {
		return "", nil
	}
	// Look the user up again here: an account disabled since the first
	// factor must not finish signing in.
	result, err := mfa.Verify(ctx, pending.UserID, code, identity.FactorTOTP)
	if err != nil || !result.Valid {
		return "", err
	}
	return pending.UserID, nil
}
```

Clear the pending cookie when the challenge succeeds, and protect the form with the same CSRF defense as your other forms.

**Send every sign-in method through the same gate.** Password sign-in, email codes and links, passkeys and external providers all end with "this is user X". Each must check `Status` before it starts a session. If only the password form enforces the second factor, an attacker routes around it with "email me a link".

## TOTP versus recovery codes

Pass the factor your form collects: `identity.FactorTOTP` on the authenticator field means a mistyped entry can never burn a recovery code, and the "use a recovery code" screen passes `identity.FactorRecovery`.

A recovery code works once. `MFAVerification.RemainingRecoveryCodes` says how many are left; when it runs low, suggest a new set. `RegenerateRecoveryCodes` replaces the whole set, so every earlier code stops working.

A refusal whose `Reason` is `replayed` was a correct code for a time step already used: an intercepted code or a double submission. `OnEvent` receives it, so alert on it apart from typos.

## Step-up for the dangerous routes

Disabling MFA and regenerating recovery codes are what an account takeover wants most. Ask for fresh proof in front of both. Either check how long ago the session signed in with `identity.RecentlyAuthenticated`, or collect a password or code in the same request as the action, which is stricter.

## How MFA interacts with reset and lockout

- **A password reset does not remove MFA.** The second factor still applies at the next sign-in, so someone with access to the user's mailbox cannot reset their way past it.
- **A wrong code never locks the account.** Lockout counts wrong passwords. MFA failures are throttled per user instead, so nobody can lock a victim out by typing bad codes.
- **Losing both factors needs a support path.** The module has no "email me past MFA" flow on purpose, since that reduces MFA to owning the mailbox. Build an identity-checked support process that calls `Disable`, and audit it.

## Say how the user signed in

Tell the authorization server which methods the sign-in used, so tokens carry them: set `Authentication` on the result your authorization code grant's hook returns to an `oauth2.AuthenticationContext` with `AMR` such as `[]string{"pwd", "otp"}` (RFC 8176) and the sign-in's `AuthTime`. An API can then require a second factor for sensitive routes.

## Before going live

- Encrypt TOTP secrets at rest, and run `contracttest.MFAEnrollment` against your store.
- Throttle verification with a limiter shared by every instance.
- Gate session creation behind the challenge on every sign-in path.
- Put `Disable` and `RegenerateRecoveryCodes` behind step-up.
- Show recovery codes once, and never log them.

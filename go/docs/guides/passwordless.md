# Sign in with email links and codes

The SQLite examples use cgo and the shared [account store](../accounts_test.go).
With a C compiler installed and cgo enabled, follow the [quick start](../quickstart.md)
and run `go test -mod=mod -run Example -v github.com/udibo/oauth2/go/docs`
to include the store and its helpers.

Let users sign in with their email address alone: you mail them a link to click, or a short code to type. Both are methods on the same `identity.Service` as password sign-in, so the store and delivery setup from [Add login over your database](add-login.md) carry over.

## Which one, and when

| | Sign-in link | Email code |
| --- | --- | --- |
| The user | Clicks a link in the email | Types six digits from the email |
| Works when the email opens on another device | No, when you bind it to the browser (recommended) | Yes |
| Guessable online | No: 32 random bytes | Yes, so every code has five tries and then dies |
| Default lifetime | 15 minutes (`MailOptions.SignInLinkTTL`) | 10 minutes (`EmailOTPOptions.Lifetime`) |

Codes suit apps where people read mail on their phone and sign in on a laptop. Links are one click when it is the same device. Offering both is common.

If Udibo Identity serves your sign-in page,
[configure the email methods in the dashboard](https://www.udibo.com/docs/identity/passwordless#turning-the-flows-on-and-off).
For an application that owns sign-in and sends its own mail, follow the
Go example below. Its delivery hooks capture messages in memory.

## Wire it up

Links need the token flow and the `Deliver` hook, with `BaseURL` pointing at the page that redeems them. Codes need an `identity.EmailOTP` over an `identity.OTPStore` and a `DeliverCode` hook:

Use `newPasswordlessService` with the imports and helpers in [`docs/passwordless_example_test.go`](../../docs/passwordless_example_test.go).

<!-- example: docs/passwordless_example_test.go/newPasswordlessService -->
```go
// newPasswordlessService adds sign-in links and emailed codes to the
// password flows. The two hooks stand in for your email provider.
func newPasswordlessService(users accounts, links *identity.DeliveryMessage, codes *identity.CodeDeliveryMessage) (*identity.Service[signUpForm, account], error) {
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewSingleCodeOTPStore(), Clock: time.Now})
	if err != nil {
		return nil, err
	}
	return identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users: users,
		Clock: time.Now,
		Mail: &identity.MailOptions{
			BaseURL: "https://auth.example.com/sign-in/link",
			Tokens:  identity.TokenFlow{Store: identity.NewMemoryTokenFlowStore(), Clock: time.Now},
			Deliver: func(_ context.Context, message identity.DeliveryMessage) error {
				*links = message
				return nil
			},
			OTP: otp,
			DeliverCode: func(_ context.Context, message identity.CodeDeliveryMessage) error {
				*codes = message
				return nil
			},
		},
	})
}
```

## Implement `identity.OTPStore`

`identity.NewMemoryOTPStore` and `identity.NewSingleCodeOTPStore` are for development and tests. In production, codes live in your database or Redis. The store keeps only a SHA-256 of each code, bound to the email and purpose, plus its remaining attempts. The method that must be atomic counts an attempt before the code is compared, so no more than the budget of guesses ever reach the comparison, even from parallel requests. Prove it with `contracttest.EmailCodes`, and with `contracttest.SingleActiveEmailCodes` when a new code should replace the last one.

## The request half: identical for everyone

`RequestSignInLink` and `RequestSignInCode` answer `nil` whether or not the address has an account, and report a failed send only through events. Answer the user the same way in every case ("If that address has an account, we sent it a link"), so the form cannot be used to find out who has an account. Both take at least the sign-in floor (250 ms) to answer, so timing does not tell either.

## The verify half

A sign-in link opens your page with its token; a code is typed into your form. Either way the result names the user, and starting the session is your job:

Use `ExampleService_RequestSignInLink` with the imports and helpers in [`docs/passwordless_example_test.go`](../../docs/passwordless_example_test.go).

<!-- example: docs/passwordless_example_test.go/ExampleService_RequestSignInLink -->
```go
// ExampleService_RequestSignInLink signs in by a link bound to the browser
// that asked for it, then by a six-digit code.
func ExampleService_RequestSignInLink() {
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
	var link identity.DeliveryMessage
	var code identity.CodeDeliveryMessage
	accountsService, err := newPasswordlessService(users, &link, &code)
	if err != nil {
		panic(err)
	}
	id, err := accountsService.SignUp(ctx, "correct horse battery staple", signUpForm{Email: "ada@example.com"})
	if err != nil {
		panic(err)
	}

	// Keep the nonce in a short-lived cookie on the browser that asked; the
	// link carries only its digest.
	bound := identity.NewSignInLinkBinding("")
	nonce := bound.Nonce.Expose()
	if err := accountsService.RequestSignInLink(ctx, "ada@example.com", identity.SignInLinkOptions{Binding: bound.Binding}); err != nil {
		panic(err)
	}
	elsewhere, err := accountsService.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{RequireBinding: true})
	if err != nil {
		panic(err)
	}
	fmt.Println("other browser:", elsewhere.Status)
	same, err := accountsService.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: nonce, RequireBinding: true})
	if err != nil {
		panic(err)
	}
	fmt.Println("same browser:", same.Status, same.UserID == id)

	if err := accountsService.RequestSignInCode(ctx, "ada@example.com"); err != nil {
		panic(err)
	}
	signedIn, err := accountsService.VerifySignInCode(ctx, "ada@example.com", code.Code.Expose())
	if err != nil {
		panic(err)
	}
	fmt.Println("code:", signedIn == id)
	// Output:
	// other browser: other-browser
	// same browser: success true
	// code: true
}
```

`VerifySignInCode` answers an empty ID for every refusal: wrong, expired, spent and unknown look the same. A link answers `LinkExpired`, `LinkInvalid` or `LinkOtherBrowser`; show the user a way to ask for a new one.

A successful link or code is a first factor, like a password. When the user has MFA, send them through the same challenge before the session starts (see [Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Bind links to the browser that asked

An unbound link signs in whoever opens it. Mail can be forwarded, previewed by a scanner or read on a shared machine, so bind each link to the browser that asked for it, as above. `identity.NewSignInLinkBinding` returns a random nonce for that browser to keep and its digest for the link to carry. The link redeems only where the nonce hashes to the binding. A link opened in another browser answers `LinkOtherBrowser` and stays unspent, so the user can still open it on the right device.

Pass the browser's existing nonce cookie to `NewSignInLinkBinding` when it has one, so links it asked for earlier keep working. Set `RequireBinding` when consuming to refuse links minted without one.

## Throttling

Requests and verifications are throttled per address: 10 per 15 minutes in process memory unless you set `MailOptions.SignInLinkLimiter`, `MailOptions.SignInCodeLimiter` or `ServiceOptions.RateLimiter`. Behind a load balancer, give them a store every instance shares. The per-code budget stops guessing one code; the rate limit stops requesting fresh codes to guess again. Add a per-IP limit at your route as well, since one attacker can try many addresses.

## A password reset voids both

`ResetPassword` voids every outstanding sign-in link and code for the user, so a link mailed before the reset cannot be used after it.

## Codes for other purposes

`identity.EmailOTP` is the code machinery on its own, for a purpose other than sign-in: confirming a new email address, or step-up before a sensitive action. It keys codes by email and a purpose string, so a code minted for one purpose never verifies another.

## Before going live

- Use stores shared by every instance for the token flow, the codes and the rate limits.
- Bind sign-in links to the requesting browser, and require the binding.
- Answer every request the same, whether or not the account exists.
- Put passwordless sign-ins through your MFA gate.
- Keep the nonce cookie `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Lax`.

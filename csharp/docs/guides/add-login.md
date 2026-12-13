# Add password login

Use `Udibo.OAuth2.Identity` for accounts your app manages. Implement
`IIdentityUserStore` with a stable subject and a unique normalized
identifier. Configure one long-lived `IdentityService` so requests share
the lockout and rate-limit state. Supply durable implementations to share
limits across processes.

For sign-up, validate the chosen password before saving an account.
This example exercises the password components with a generated test value.

```csharp
var password = Pkce.GenerateVerifier();
var policy = new PasswordPolicy { MinLength = 15 };
await policy.AssertAsync(password);
var passwords = new PasswordIdentityService();
var credential = await passwords.HashAsync(password);
if (!await passwords.VerifyAsync(password, credential)) throw new InvalidOperationException();
```

Use `SignUpAsync` and `SignInAsync` on the identity service for actual
requests. Give a generic response for unknown accounts and incorrect
passwords. Keep the failed sign-in delay enabled. Preserve throttling and
its retry interval. After a successful password check, complete required
[MFA](add-mfa.md) before starting a session. Renew the session identifier
and record the authentication time.

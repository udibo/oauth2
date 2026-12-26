# Add password login

Use `Udibo.OAuth2.Identity` for accounts your app manages. Implement
`IIdentityUserStore` with a stable subject and a unique normalized
identifier. Configure one long-lived `IdentityService` so requests share
the lockout and rate-limit state. Supply durable implementations to share
limits across processes.

The [guide fixture](../../examples/GuideAccounts.cs) implements the store
operations needed for this sign-up and sign-in round trip. Its email key
uses the same normalization as the service. In production, enforce uniqueness
in the database and pass the password from the submitted form as a `Secret`.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block. Copy the linked fixture into `GuideAccounts.cs` and add `using Udibo.OAuth2.Identity;` at the top of that file.

```csharp
var identity = new IdentityService<GuideUser>(new()
{
    Users = new GuideAccounts(),
    NormalizeIdentifier = Identifiers.FoldEmail,
    PasswordPolicy = new() { MinLength = 15 },
    Lockout = new DefaultAccountLockout(new MemoryLockoutStore()),
    SignInLimiter = new DefaultRateLimiter(new MemoryRateLimitStore())
});

const string email = "alex@example.org";
var password = Secret.RandomToken();
var created = await identity.SignUpAsync(new() { ["email"] = email }, password);
var signedIn = await identity.SignInAsync(email, password);
if (signedIn?.Id != created.Id) throw new InvalidOperationException();
```

The service checks the password policy and stores a hash on sign-up.
A successful sign-in identifies the same account by its stable subject.
Give a generic response for unknown accounts and incorrect
passwords. Keep the failed sign-in delay enabled. Preserve throttling and
its retry interval. After a successful password check, complete required
[MFA](add-mfa.md) before starting a session. Renew the session identifier
and record the authentication time.

If this application also [hosts the authorization server](host-an-authorization-server.md),
use the authenticated subject for the pending browser request. The password
check identifies the account. Ask separately which scopes the client can use.

## Keep account IDs stable

When moving an existing account, [upgrade the imported hash](migrate-passwords.md)
after successful verification. Keep the same account ID when a person adds
a [passkey](add-passkeys.md) or uses an [email sign-in link](passwordless.md).
Bind each passkey ceremony or link to the browser that requested it.

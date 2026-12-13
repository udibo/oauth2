# Add passkeys

Choose a stable relying-party ID and a short, explicit list of permitted
HTTPS origins. A change to this ID can strand existing credentials.
Keep ceremony state and credentials in separate stores.

```csharp
var site = new PasskeyRelyingParty("app.example", "Blog", ["https://app.example"]);
var passkeys = new PasskeyService(new()
{
    Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore()
});
var start = await passkeys.StartRegistrationAsync(site, new("user-7", "alex"));
if (start.Options.Count == 0) throw new InvalidOperationException();
```

Start registration from a recently authenticated session. Give the
browser the creation options and keep the ceremony identifier bound to
that session. Pass the response to `FinishRegistrationAsync` with the same
subject. Store the credential only after successful verification.

For sign-in call `StartAuthenticationAsync` and `FinishAuthenticationAsync`.
Use a trusted rate-limit key for an anonymous start. Check the result and
require user verification when your policy calls for it. A consumed
challenge cannot be retried. Start a new ceremony after a refusal.
Replace both memory stores with durable atomic stores before deployment.

# Add passkeys

Choose a stable relying-party ID and a short, explicit list of permitted
HTTPS origins. A change to this ID can strand existing credentials.
Keep ceremony state and credentials in separate stores.
To sign in on a domain outside the RP ID, such as a customer's own domain,
set `RelatedOrigins` and serve the same origins in the `origins` array of
`https://{Id}/.well-known/webauthn`; browsers fetch that file first.

This example uses a software authenticator from Udibo.OAuth2.Testing.
In an app, replace the device calls with browser credential creation and
assertion. Bind the assertion to the signed-in account when using a
passkey as a second factor.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var site = new PasskeyRelyingParty("app.example", "Blog", ["https://app.example"]);
var passkeys = new PasskeyService(new()
{
    Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore()
});
var start = await passkeys.StartRegistrationAsync(site, new("user-7", "alex"));
using var device = new TestPasskeyAuthenticator(new()
{
    Origin = "https://app.example", Algorithms = [PasskeyAlgorithm.ES256]
});
var registration = await device.RegisterAsync(start.Options);
var saved = await passkeys.FinishRegistrationAsync(
    site, start.CeremonyId, "user-7", registration);
if (saved is not PasskeyResult.Accepted) throw new InvalidOperationException();

var challenge = await passkeys.StartAuthenticationAsync(site, "user-7");
var assertion = await device.AuthenticateAsync(challenge.Options);
var result = await passkeys.FinishAuthenticationAsync(
    site, challenge.CeremonyId, assertion, "user-7");
if (result is not PasskeyResult.Accepted) throw new InvalidOperationException();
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
[Open two connections to the same store](testing.md#check-a-store-implementation)
and have both try to consume one challenge. Only one should succeed.

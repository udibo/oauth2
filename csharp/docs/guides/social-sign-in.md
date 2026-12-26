# Connect an external sign-in provider

Register an HTTPS callback with the provider. Keep the client secret in
server-side configuration. This local example builds a request with a
temporary client secret and makes no network call.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var provider = ExternalProviders.GitHub(new()
{
    ClientId = "blog", ClientSecret = Pkce.GenerateVerifier()
});
var flow = new ExternalAuthFlow(provider);
var start = await flow.StartAsync("https://app.example/auth/github");
var pending = start.Transient.ToStored();
```

Keep `pending` in protected single-use storage bound to the initiating
browser. Redirect to `start.Url`. At the callback take the transaction
atomically and pass the restored state and original ordered parameters
to `FinishAsync`. Preserve repeated parameters so the verifier can reject
them. Do not log authorization codes or pending state.

Use provider and subject together to locate the account. Never link
accounts on matching email alone. Require the existing user to authorize
linking. After linking, [check the local account ID](add-login.md#keep-account-ids-stable).
Signing in through either method should still return the original account.

For OpenID Connect configure the expected issuer and trusted keys.
The ID token signature and subject must verify before using profile data.

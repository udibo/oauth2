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

For OpenID Connect configure the expected issuer and trusted keys.
The ID token signature and subject must verify before using profile data.

## Sign in with Microsoft

Choose who can sign in to your application in Microsoft’s global cloud.
National clouds are unsupported.

- `common` accepts work, school and personal accounts.
- `organizations` accepts work and school accounts only.
- A directory GUID such as `72f988bf-86f1-41af-91ab-2d7cd011db47` restricts
  sign-in to that Microsoft Entra directory.

In Microsoft Entra, open **App registrations** and choose supported account
types that match `audience`. Register the exact callback URL (for example,
`https://example.com/auth/microsoft/callback`) as a **Web** redirect URI. Use
the application (client) ID and the client secret’s **value**. The secret ID
will not work. Store the value on the server and replace it before it expires.

In the [NuGet project](../quickstart.md#start-with-nuget), replace `Program.cs`
with this example. Run `dotnet run` and expect `microsoft`. The example uses
disposable credentials and makes no network requests.

```csharp
using Udibo.OAuth2;
using Udibo.OAuth2.Identity;

var provider = ExternalProviders.Microsoft(new()
{
    ClientId = "demo-web", ClientSecret = Pkce.GenerateVerifier()
}, audience: "common");
var flow = new ExternalAuthFlow(provider);
Console.WriteLine(provider.Id);
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `EmailVerified` stays false even when
`xms_edov` is true. A directory administrator can supply someone else’s
address. Domain verification does not prove control of that mailbox.

## Resolve the profile to an account

Keep a unique key on `(provider, subject)`. Look up that pair first.

1. If it matches, sign in the linked user, even if their email changed.
2. If neither the pair nor the email matches, you can create a new account
   and store the pair if you allow sign-up. Keep unverified addresses unverified.
3. If only the email matches, link automatically only when **both** the
   provider and the local account have verified the address. Microsoft never
   meets this condition. Otherwise refuse the sign-in and ask the account
   owner to sign in with their existing method and link from settings.

Require a fresh authenticated session and a same-origin `POST` for manual
linking. Notify the owner when a method is added. Complete any required MFA
before starting the session. See [how to keep account IDs stable](add-login.md#keep-account-ids-stable).

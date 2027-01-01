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
`xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
[can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
A verified domain does not prove control of that mailbox.

## Check the provider settings

Register the exact callback URL you pass to the connector, including the path
and trailing slash. Leave out any fragment. The connector refuses a callback URL
with a `#`, even at the very end. Write a hash inside a query value as `%23`.
Use separate development credentials. Keep secrets on the
server. Give each provider its own callback and bind single-use state to the
browser. Discord, Google, GitHub, Microsoft and generic OpenID Connect use S256 PKCE.

**[Google](https://developers.google.com/identity/openid-connect/openid-connect).**
In Google Cloud create a Web application OAuth client and add the authorized
redirect URI. Supply the client ID and secret. The preset discovers endpoints
from `https://accounts.google.com` and requests `openid email profile`. Key on
`sub`. For Workspace restrictions check the validated `hd` claim against your
allowlist. The email suffix and a login hint cannot establish membership.
[Google warns](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
that even a verified third-party address outside Gmail and Workspace may have
changed hands. Require fresh proof before linking such an address.

**[GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).**
Open Settings → Developer settings → OAuth Apps → New OAuth App. Register
up to 10 callback URLs. Use the ID and secret with the
[authorization code flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).
Keep `read:user` and `user:email`. The subject is the user ID, independent of
login changes. The preset prefers the primary [email](https://docs.github.com/en/rest/users/emails),
then a verified address, then the first available one. Only the chosen entry’s
verification counts. A public profile fallback is unverified. Email can be absent.

GitHub user tokens can expire after eight hours, and new GitHub apps can’t turn
that off from January 5, 2027. The preset reads the profile once during the
callback, then discards the access and refresh tokens, so sign-in never needs to
refresh them. Your app’s session has its own lifetime and doesn’t end when
GitHub’s token does.

GitHub.com rejects callback URLs with a fragment from February 1, 2027. If yours
has one, register the URL without it, then change the URL your app sends.

**[Apple](https://developer.apple.com/help/account/configure-app-capabilities/configure-sign-in-with-apple-for-the-web/).**
Associate a Services ID (web client ID) with a primary App ID enabled for
Sign in with Apple. Register the domain and HTTPS return URL. Apple excludes
localhost, IP addresses and fragments. Keep the Team ID, Key ID and
[one-time download](https://developer.apple.com/help/account/keys/create-a-private-key/)
of the `.p8` key on the server. The connector needs a P-256 key in PKCS#8
PEM form. Use a separate signing configuration per Services ID. The [ES256 client secret](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret)
goes in the token request body and lasts at most six months.
With `name` or `email`, accept a size-limited form POST. Read code and state
from the body, preserve duplicates and use a `Secure; HttpOnly; SameSite=None`
transaction cookie. Keep state and nonce checks enabled. Apple uses no PKCE
in this preset. Check a supplied callback `iss` against `https://appleid.apple.com`.
Validate and save the [first authorization’s name](https://developer.apple.com/documentation/signinwithapple/configuring-your-webpage-for-sign-in-with-apple)
from `user` after the callback succeeds. Later ID tokens cannot recover it.
[Apple relay addresses](https://developer.apple.com/news/?id=1ptvdtcm) can end in
`@private.icloud.com` or `@privaterelay.appleid.com`. Use the profile’s verification flag. Users can stop
forwarding. [Register sending domains](https://developer.apple.com/help/account/configure-app-capabilities/configure-private-email-relay-service/)
and authenticate mail with SPF or DKIM.

**[Discord](https://docs.discord.com/developers/topics/oauth2).**
Register the OAuth2 redirect in the Developer Portal and supply the client ID
and secret. The preset uses fixed endpoints and [GET /users/@me](https://docs.discord.com/developers/resources/user)
with `identify` for the stable user ID and `email` for an optional address
and its `verified` flag. Display names can change.

Use `ExternalProviders.Discord` from version 0.3.1 or later. Pass the complete callback
to the flow, including `iss`. The preset requires [Discord’s exact issuer](https://docs.discord.com/developers/topics/oauth2#issuer-identification)
`https://discord.com` before it exchanges the code. It binds the code to the
attempt with S256 PKCE. Keep codes out of logs and referrers.

**[Generic OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html).**
Configure a trusted HTTPS issuer, distinct provider ID, client ID and the
secret for a confidential client. Request `openid` and add `profile email`
as needed. Pin the exact [discovery issuer](https://openid.net/specs/openid-connect-discovery-1_0.html)
and share the discovery cache when rebuilding connectors. Never take endpoints
from request data. Reject insecure endpoints and redirects. Check callback
[`iss`](https://www.rfc-editor.org/rfc/rfc9207.html) before exchange and require it
when advertised. Require a signed ID token (RS256 or ES256) and verify it
against the issuer’s keys. Keep issuer, audience, authorized party, nonce and
time checks enabled. The default clock tolerance is 120 seconds. Keep the
`at_hash` check when the claim is present. Require the same `sub` in UserInfo and the
ID token. Never transfer verification to an address from another source.

**How the client secret is sent.** `OAuth2Provider` puts the client ID and
secret in the token request body. For a provider that reads them only from an
HTTP Basic header, set `AuthenticationMethod =
ClientAuthenticationMethod.ClientSecretBasic`. `OidcProvider` starts from
Basic and takes the same choice through `AuthenticationMethod`, for a provider
that accepts only the body. The configuration is refused when the method has
no secret to send.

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

### Try two callbacks

Pass profiles only from trusted connectors. Allow automatic linking only when
you trust the issuer to verify ownership of this particular mailbox.
Assign each issuer a permanent, unique provider ID. Disable automatic linking
for other sources, even when they report a verified email. Ignore raw flags.

A positive ID selects an account.
On `null`, stop and ask the owner to sign in the existing way. Never start a
session or attach a method on that path. Finish required MFA before sign-in.

The example starts with verified account 1 and unverified account 2.
A Microsoft address matching account 1 cannot select it. Two first sign-ins
without an email share new account 3. When the same identity later supplies
account 1’s address, its existing link still wins.

One shared lock protects both the lookup and the write in this single-process example.
In production, commit account creation and identity insertion in one
transaction with unique keys for the provider and subject pair and for
nonempty email addresses. On a conflict roll back and retry the whole lookup.
Use your account store’s email comparison rules. Never use an unverified
address for recovery.

Use the same NuGet project, replace `Program.cs` and run `dotnet run`.

```csharp
var gate = new object();
var accounts = new Dictionary<string, (int Id, bool Verified)> {
    ["owner@example.org"] = (1, true), ["pending@example.org"] = (2, false)
};
var links = new Dictionary<(string, string), int>();
int nextId = 3;

int? Resolve(ExternalProfile profile)
{
    var key = (profile.Provider, profile.Subject);
    lock (gate)
    {
        if (links.TryGetValue(key, out var user)) return user;
        var email = profile.Email;
        if (!string.IsNullOrEmpty(email) && accounts.TryGetValue(email, out var account))
        {
            if (!profile.EmailVerified || !account.Verified) return null;
            user = account.Id;
        }
        else
        {
            user = nextId++;
            if (!string.IsNullOrEmpty(email)) accounts.Add(email, (user, profile.EmailVerified));
        }
        links.Add(key, user);
        return user;
    }
}

var ms = new ExternalProfile {
    Provider = "microsoft", Subject = "tenant:object", Email = "owner@example.org",
    EmailVerified = false, Raw = new() { ["xms_edov"] = true, ["email_verified"] = true }
};
var trusted = ms with { Provider = "google", EmailVerified = true, Raw = new() };
if (Resolve(ms) != null || Resolve(trusted with { Email = "pending@example.org" }) != null
    || Resolve(trusted) != 1 || Resolve(ms) != null) throw new InvalidOperationException();
var first = ms with { Email = null };
var results = await Task.WhenAll(Task.Run(() => Resolve(first)), Task.Run(() => Resolve(first)));
if (results[0] != 3 || results[1] != 3 || Resolve(ms) != 3
    || Resolve(ms with { Subject = "other" }) != null) throw new InvalidOperationException();
```

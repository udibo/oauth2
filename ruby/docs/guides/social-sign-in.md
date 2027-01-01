# Add social sign-in

Register the callback URL with the provider. Bind the transient record
to the initiating session and keep it out of the browser. This example
constructs a GitHub authorization request without contacting the provider.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity`.
Save the first example as `provider.rb` and run
`bundle exec ruby provider.rb`. It exits silently after checking the
GitHub redirect host and the type of the saved sign-in state.

```ruby
require "udibo/oauth2/identity"

flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(
  provider: "github", client_id: "registered-client",
  client_secret: Udibo::OAuth2::Secret.new(SecureRandom.hex(32))
)
attempt = flow.start(redirect_uri: "https://app.example/auth/github")
raise unless URI.parse(attempt.fetch(:url).expose).host == "github.com"
raise unless attempt.fetch(:transient).is_a?(Udibo::OAuth2::Secret)
```

For storage across requests, use `flow.stored_transient` only inside an
encrypted, authenticated session adapter. The returned hash contains the
plaintext PKCE verifier when one is used. Preserve its string keys. Use
`flow.restore_transient` on the decrypted record before finishing sign-in.

Send the URL in a redirect response. At the callback, atomically take
the stored record and call `flow.finish(params: params, transient: record)`.
Preserve repeated callback parameters until validation. A failed exchange
should restart sign-in with new state.

For OpenID Connect, the flow validates
the ID token signature and checks that UserInfo refers to the same subject.
Treat provider failures as upstream failures and keep details private.

If the account already requires a second factor, [check its enrollment after the callback](add-mfa.md#connect-the-second-step-to-sign-in).
Keep the sign-in pending until the person completes that step.

## Configure Sign in with Apple

Keep the P-256 private key in the application's secret store. Build a
separate client assertion factory for each Services ID. Its cache is
process-local. The following example uses an ephemeral key for testing.

```ruby
require "udibo/oauth2/identity"

identity = Udibo::OAuth2::Identity
pem = OpenSSL::PKey::EC.generate("prime256v1").private_to_pem
factory = identity::AppleClientSecret.new(
  client_id: "com.example.app", team_id: "team", key_id: "key",
  private_key: Udibo::OAuth2::Secret.new(pem)
)
identity::ExternalAuthFlow.new(
  provider: "apple", client_id: "com.example.app", apple_client_secret: factory
)
```

Set `expires_in` and `renew_before` in seconds on the factory if your
deployment rotates keys more frequently. A call to `generate` makes a
fresh assertion without changing the cache.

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

With the bundle above, save this as `microsoft.rb` and run `bundle exec ruby
microsoft.rb`. It constructs the flow and exits silently. The example uses
disposable credentials and makes no network requests.

```ruby
require "securerandom"
require "udibo/oauth2/identity"

flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(
  provider: "microsoft", audience: "common", client_id: "demo-web",
  client_secret: Udibo::OAuth2::Secret.new(SecureRandom.hex(32))
)
raise unless flow.is_a?(Udibo::OAuth2::Identity::ExternalAuthFlow)
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `:email_verified` stays false even
when `xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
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

From version 0.5.2, pass `provider: "discord"` to `ExternalAuthFlow.new`.
Pass the complete callback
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

**How the client secret is sent.** The `oauth2` provider puts the client ID
and secret in the token request body. For a provider that reads them only from
an HTTP Basic header, set `token_endpoint_auth_method: "client_secret_basic"`.
The `oidc` provider starts from Basic and takes the same choice through
`token_endpoint_auth_method:`, for a provider that accepts only the body. The
configuration is refused when the method has no secret to send.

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
before starting the session.

### Try two callbacks

Pass profiles only from trusted connectors. Allow automatic linking only when
you trust the issuer to verify ownership of this particular mailbox.
Assign each issuer a permanent, unique provider ID. Disable automatic linking
for other sources, even when they report a verified email. Ignore raw flags.

For multiple issuers using the same generic connector, replace its shared
`"oidc"` or `"oauth2"` tag after validation. For example, pass
`profile.merge(provider: "discord")` only from the configured Discord flow.
Never take this ID from query parameters.

A positive ID selects an account.
On `nil`, stop and ask the owner to sign in the existing way. Never start a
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

Save as `accounts.rb` and run `bundle exec ruby accounts.rb`.

```ruby
lock = Mutex.new
accounts = { "owner@example.org" => [1, true], "pending@example.org" => [2, false] }
links = {}
next_id = 3

resolve = lambda do |profile|
  key = profile.fetch_values(:provider, :subject)
  email = profile[:email]
  lock.synchronize do
    next links[key] if links.key?(key)

    if email && !email.empty? && accounts.key?(email)
      user, verified = accounts.fetch(email)
      next nil unless profile[:email_verified] == true && verified
    else
      user = next_id
      next_id += 1
      accounts[email] = [user, profile[:email_verified] == true] if email && !email.empty?
    end
    links[key] = user
  end
end

ms = { provider: "microsoft", subject: "tenant:object", email: "owner@example.org",
       email_verified: false, raw: { "xms_edov" => true, "email_verified" => true } }
raise unless resolve.call(ms).nil?
trusted = ms.merge(provider: "google", email_verified: true, raw: {})
raise unless resolve.call(trusted.merge(email: "pending@example.org")).nil?
raise unless resolve.call(trusted) == 1
raise unless resolve.call(ms).nil?
jobs = 2.times.map { Thread.new { resolve.call(ms.merge(email: nil)) } }
raise unless jobs.map(&:value) == [3, 3]
raise unless resolve.call(ms) == 3
raise unless resolve.call(ms.merge(subject: "other")).nil?
```

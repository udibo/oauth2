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
when `xms_edov` is true. A directory administrator can supply someone else’s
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
before starting the session.

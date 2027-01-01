# External sign-in

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Let users sign in to your app with an account they already have elsewhere.
`ExternalAuthFlow` runs the redirect to the provider and back, checks the
answer, and hands you a verified `ExternalProfile`. It stores nothing: you
keep one small value between the two requests, and you decide what the
profile means for your accounts.

This builds on [Add login over your database](add-login.md); external
sign-in is one more way for your sign-in page to find out who the user is.
Everything here is in `com.udibo.oauth2.identity.external`.

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| An `ExternalProvider`   | The library   | A connector: `OidcProvider`, Google, Apple, Microsoft, GitHub, Discord, or plain OAuth 2.0 |
| `ExternalAuthFlow`      | The library   | Builds the redirect, checks the callback, redeems the code          |
| `ExternalAuthTransient` | You keep it   | The attempt's `state`, PKCE verifier and nonce, between the two requests |
| An identities table     | You           | Maps `(provider, subject)` to your users                            |
| Your session            | You           | Starts once you have resolved the profile to an account             |

Every connector sends its requests through an `HttpTransport`
(`SocketHttpTransport` unless you pass one with `transport`), with a 10-second
deadline and a 64 KiB response cap.

## Configure a provider

Register your app and its callback URL with the provider. For example,
a Google callback might use `https://example.com/auth/google/callback`.
Check which credentials the provider requires for the code exchange.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.external.ExternalAuthException;
import com.udibo.oauth2.identity.external.ExternalAuthFlow;
import com.udibo.oauth2.identity.external.GithubProvider;
import com.udibo.oauth2.identity.external.OidcProvider;

final class Providers {
  static ExternalAuthFlow google() throws ExternalAuthException {
    return ExternalAuthFlow.builder(
            OidcProvider.google(env("GOOGLE_CLIENT_ID"), Secret.of(env("GOOGLE_CLIENT_SECRET")))
                .build())
        .build();
  }

  static ExternalAuthFlow github() {
    return ExternalAuthFlow.builder(
            GithubProvider.builder(env("GITHUB_CLIENT_ID"), Secret.of(env("GITHUB_CLIENT_SECRET")))
                .build())
        .build();
  }

  /**
   * Any OpenID Connect provider, by its issuer: your company's identity provider,
   * Okta or Keycloak.
   */
  static ExternalAuthFlow company() throws ExternalAuthException {
    return ExternalAuthFlow.builder(
            OidcProvider.builder("https://login.example-corp.com", env("CORP_CLIENT_ID"))
                .id("corp")
                .displayName("Example Corp")
                .clientSecret(Secret.of(env("CORP_CLIENT_SECRET")))
                .build())
        .build();
  }

  private static String env(String name) {
    String value = System.getenv(name);
    if (value == null) {
      throw new IllegalStateException("missing " + name);
    }
    return value;
  }

  private Providers() {}
}
```

`OidcProvider` reads the issuer's discovery document, verifies the ID token's
signature, issuer, audience, expiry and nonce, and uses PKCE. Give each
provider a distinct `id`; the id is how you key identities.

### Sign in with Microsoft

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

Save this as `MicrosoftLogin.java` with the [guide
dependencies](../../README.md#compile-individual-guide-examples). Call
`configure` with your application ID and a `Secret` from server-side
configuration.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.external.ExternalAuthException;
import com.udibo.oauth2.identity.external.ExternalAuthFlow;
import com.udibo.oauth2.identity.external.MicrosoftProvider;

final class MicrosoftLogin {
  static ExternalAuthFlow configure(String clientId, Secret clientSecret)
      throws ExternalAuthException {
    return ExternalAuthFlow.builder(
            MicrosoftProvider.builder("common", clientId, clientSecret).build())
        .build();
  }
}
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `emailVerified()` stays false even
when `xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
[can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
A verified domain does not prove control of that mailbox.

### Sign in with Apple

Your server signs a JWT with your Sign in with Apple private key.
The connector sends that JWT to Apple as `client_secret` when it
exchanges the authorization code. Keep the `.p8` key on your server.

Set the Team ID, Key ID, Services ID (client ID) and private key in
`AppleClientSecretOptions`. Pass the options to `AppleProvider.builder`.

With the default `name` and `email` scopes, the callback is a form
POST. If Apple returns a name in the `user` field on first authorization,
validate and save it then. Later sign-ins can omit this field.

### Discord, and other plain OAuth 2.0 providers

`OAuth2Provider.discord(clientId, clientSecret)` uses fixed endpoints.
For another
provider that has no OpenID Connect, build one with
`OAuth2Provider.builder(id, displayName)` from its endpoints and an
`OAuth2ProfileMapper` that turns its user-info answer into an
`ExternalProfile`.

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

Use `OAuth2Provider.discord` from version 0.6.1 or later. Pass the complete callback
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
HTTP Basic header, set
`.tokenEndpointAuthMethod(ClientAuthMethod.CLIENT_SECRET_BASIC)`.
`OidcProvider` starts from Basic and takes the same choice through
`tokenEndpointAuthMethod`, for a provider that accepts only the body. The
configuration is refused when the method has no secret to send.

## The two routes

Each provider needs a start route and a callback route. The start route keeps
the transient in a sealed cookie and redirects; the callback route reads the
cookie back, clears it, and finishes.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import com.udibo.oauth2.identity.external.ExternalAuthFlow;
import com.udibo.oauth2.identity.external.ExternalAuthStartResult;
import com.udibo.oauth2.identity.external.ExternalAuthTransient;
import com.udibo.oauth2.identity.external.ExternalProfile;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;

final class GoogleRoutes {
  static final String CALLBACK = "https://example.com/auth/google/callback";

  /** The cookie's lifetime: no longer than the flow lets an attempt take. */
  static final Duration COOKIE_MAX_AGE = Duration.ofMinutes(10);

  /** A redirect to the provider, and the value of the cookie to set beside it. */
  record Redirect(String url, String cookie) {}

  private final ExternalAuthFlow flow;
  private final SealKey key;

  GoogleRoutes(ExternalAuthFlow flow, Secret cookieSecret) {
    this.flow = flow;
    this.key = SealKey.derive(cookieSecret, "external-sign-in");
  }

  /** GET /auth/google. */
  Redirect start() throws Exception {
    ExternalAuthStartResult started = flow.start(CALLBACK);
    byte[] transientJson = started.transientState().toJson().expose().getBytes(StandardCharsets.UTF_8);
    return new Redirect(started.url(), Seal.seal(key, transientJson));
  }

  /**
   * GET /auth/google/callback: {@code callback} is the request's path and query. Clear the cookie
   * before calling this, whatever happens next.
   */
  Optional<ExternalProfile> callback(String cookie, String callback) throws Exception {
    Optional<byte[]> opened = Seal.unseal(key, cookie);
    if (opened.isEmpty()) {
      return Optional.empty(); // No sign-in in progress.
    }
    ExternalAuthTransient transientState =
        ExternalAuthTransient.fromJson(Secret.of(new String(opened.get(), StandardCharsets.UTF_8)));
    return Optional.of(flow.finish(callback, transientState));
  }
}
```

`finish` checks that the transient belongs to this provider and is younger
than ten minutes (`maxTransientAge`), compares the callback's `state` in
constant time, rejects an `iss` that is not the provider's (RFC 9207), and
redeems the code with the PKCE verifier. A failure is an
`ExternalAuthException` whose `code()` says which check refused it. Apple
answers with a `form_post`, so pass its callback's body instead of the query.

## Keep the transient safe

The transient is not a credential, but it is the defense against someone
completing a sign-in in your user's browser, so treat its cookie like one:

- **Sealed.** `Seal.seal` encrypts and authenticates it under a `SealKey`
  derived from a secret you keep in your secret manager.
- **`HttpOnly`, `Secure`, and scoped** to the callback path. Use
  `SameSite=Lax`: the provider redirects back with a top-level GET, which
  `Strict` would drop.
- **Short-lived,** with a `Max-Age` no longer than the flow's ten minutes.
- **One use.** Clear it at the top of the callback, before any branch can
  return.

## Resolve the profile to an account

`ExternalProfile` carries `provider`, `subject`, `email`, `emailVerified`,
display fields, and the provider's `raw` claims. Two rules decide what to do
with it.

**Key identities by `(provider, subject)`, never by email.** `subject` is the
provider's stable id for the user. Email addresses change, get reassigned, and
from a provider you don't control are just a string it chose to send. Keep a
separate identities table with a unique constraint on `(provider, subject)`,
so one user can hold several sign-in methods.

**Treat `emailVerified() == false` as untrusted.** It is `true` only when the
provider positively said the address is verified.

That gives three cases:

1. The `(provider, subject)` pair is already in your identities table: sign
   in that user.
2. No identity, and no user with that email: create the user and the identity
   (if you allow sign-up this way).
3. No identity, but a user with that email exists: link automatically only
   when the provider verified the email **and** your user's email is
   verified. Otherwise refuse, and ask the user to sign in with their existing
   method and connect the provider from their account settings.

Linking on an unverified address, on either side, hands the account to anyone
who can make a provider claim the victim's email. Also notify the account
owner whenever a sign-in method is attached, and start user-initiated linking
from a same-origin `POST`, not a `GET`.

A verified external profile is a first factor like a password. When the user
has MFA, send them through the same challenge before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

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

Run the following class as `Accounts.java` with the identity dependency.

```java
import com.udibo.oauth2.identity.external.ExternalProfile;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

public final class Accounts {
  record Key(String provider, String subject) {}
  record Account(int id, boolean verified) {}

  private final Map<Key, Integer> links = new HashMap<>();
  private final Map<String, Account> accounts = new HashMap<>();
  private int nextId = 3;

  synchronized Integer resolve(ExternalProfile profile) {
    var key = new Key(profile.provider(), profile.subject());
    if (links.containsKey(key)) return links.get(key);
    String email = profile.email();
    Account account = accounts.get(email);
    if (account != null) {
      if (!profile.emailVerified() || !account.verified()) return null;
    } else {
      account = new Account(nextId++, profile.emailVerified());
      if (email != null && !email.isEmpty()) accounts.put(email, account);
    }
    links.put(key, account.id());
    return account.id();
  }

  static ExternalProfile sample(String provider, String subject, String email, boolean verified) {
    return new ExternalProfile(provider, subject, email, verified, null, null, null, null,
        provider.equals("microsoft") ? Map.of("xms_edov", true, "email_verified", true) : Map.of());
  }

  public static void main(String[] args) {
    var store = new Accounts();
    store.accounts.put("owner@example.org", new Account(1, true));
    store.accounts.put("pending@example.org", new Account(2, false));
    var ms = sample("microsoft", "tenant:object", "owner@example.org", false);
    if (store.resolve(ms) != null
        || store.resolve(sample("google", ms.subject(), "pending@example.org", true)) != null
        || store.resolve(sample("google", ms.subject(), ms.email(), true)) != 1
        || store.resolve(ms) != null) throw new AssertionError();
    var first = sample("microsoft", ms.subject(), null, false);
    var a = CompletableFuture.supplyAsync(() -> store.resolve(first));
    var b = CompletableFuture.supplyAsync(() -> store.resolve(first));
    if (a.join() != 3 || b.join() != 3 || store.resolve(ms) != 3
        || store.resolve(sample("microsoft", "other", ms.email(), false)) != null)
      throw new AssertionError();
  }
}
```

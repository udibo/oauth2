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
when `xms_edov` is true. A directory administrator can supply someone else’s
address. Domain verification does not prove control of that mailbox.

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

`OAuth2Provider.discord(clientId, clientSecret)` is ready to use. For another
provider that has no OpenID Connect, build one with
`OAuth2Provider.builder(id, displayName)` from its endpoints and an
`OAuth2ProfileMapper` that turns its user-info answer into an
`ExternalProfile`.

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

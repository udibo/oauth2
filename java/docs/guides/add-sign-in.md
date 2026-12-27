# Sign users in with a backend-for-frontend

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

A backend-for-frontend (BFF) signs browser users in at an OpenID provider and
keeps their tokens on the server. The browser holds only an HttpOnly session
cookie; your backend turns it into the session's access token for each API
call. This guide serves the BFF's routes from a servlet container, protects
routes with it, and forwards calls to a separate API.

The provider can be Udibo, your own authorization server, or any provider
that speaks OAuth 2.0 and OpenID Connect.

[Run sign-in and a protected API on loopback](servlet-browser.md) with embedded Tomcat and a local provider.

## Which Spring Boot OAuth2 client do I need?

Decide which component will own the browser redirect and callback.
For [Spring Security OAuth2 Login](https://docs.spring.io/spring-security/reference/servlet/oauth2/login/index.html),
check which filter chain handles the login and callback. Check separately
how the [OAuth2 client](https://docs.spring.io/spring-security/reference/servlet/oauth2/client/index.html)
obtains access tokens for outbound calls.

To try the servlet backend in this guide, give `BffServlet` a registered
callback URL of its own. Check that the request reaches that servlet,
the browser session belongs to the signed-in user and logout clears
the session.

Replacing a client in an existing app? First
[record what the current provider expects](adopt-with-your-current-provider.md#before-you-change-code).
Run the callback and API checks against that issuer before changing where
users sign in.

This guide uses the servlet adapter for browser sign-in. If you also
serve a bearer API from the same Spring Boot app,
[test the API and browser routes together](protect-an-api.md#test-jwt-audience-and-scope-in-spring-boot).
The API must check the access token's audience and scopes even after
the client has verified the ID token.

## What you need

Register your backend at the provider as a confidential client:

| Value                | Use                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------- |
| Issuer URL           | The provider's issuer; the BFF reads its endpoints from the issuer's metadata       |
| Client ID and secret | The backend's registration; the secret never reaches the browser                    |
| Callback URL         | An exact registered URL on your app's origin, such as `https://app.example.com/auth/callback` |
| Scopes               | What sign-in asks for, such as `openid profile` plus your API's scopes              |

`Bff` lives in the core artifact, `com.udibo:udibo-oauth2`, and needs no web
framework. The servlets that serve it are in `com.udibo:udibo-oauth2-servlet`.

## How sign-in flows

1. The browser posts to `/auth/login`. The BFF stores the pending sign-in
   (state and PKCE verifier) and redirects to the provider.
2. The user signs in there, and the provider redirects back to
   `/auth/callback` with a code.
3. The BFF exchanges the code, with PKCE and its client secret, checks the ID
   token, stores the tokens in a session, and sets the session cookie.
4. Later requests carry the cookie. `Bff.protect` resolves it to the access
   token, refreshing it near expiry, and checks it like any bearer token.

## Test server-side PKCE in Java

The `com.udibo:udibo-oauth2` library supports the authorization code
flow with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2).
`DirectClient.authorize` saves a verifier in the pending request store
and sends the challenge in the browser URL. `DirectClient.callback`
claims the pending request and exchanges the code using that verifier.

Check this before connecting the servlet to an external issuer. This test
uses a public client and an [in-process provider](testing.md#test-an-app-that-signs-in-with-udibo).
The confidential backend below also authenticates the client.

In an empty Java 21 project with Gradle 9, create an empty
`settings.gradle.kts`. Save the following as `build.gradle.kts`.

```kotlin
plugins { java }
repositories { mavenCentral() }
dependencies {
  implementation(platform("com.udibo:udibo-oauth2-bom:0.11.0"))
  implementation("com.udibo:udibo-oauth2")
  testImplementation("com.udibo:udibo-oauth2-testing")
}

tasks.register<JavaExec>("checkSignIn") {
  classpath = sourceSets["test"].runtimeClasspath
  mainClass.set("SignInCheck")
}
```

Save this as `src/test/java/SignInCheck.java`. Run `gradle checkSignIn`.

```java
import com.udibo.oauth2.AuthorizeOptions;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.MemoryAuthRequestStorage;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.testing.FakeTenant;
import com.udibo.oauth2.testing.FakeTenantClient;
import com.udibo.oauth2.testing.FakeTenantUser;
import java.net.URI;

public final class SignInCheck {
  public static void main(String[] args) throws Exception {
    String callback = "https://app.example/callback";
    var tenant = FakeTenant.builder("https://issuer.example").build();
    tenant.addClient(FakeTenantClient.builder("web").redirectUris(callback).build());
    tenant.addUser(FakeTenantUser.builder("42", "ada").build());
    tenant.signInAs("42");
    var client = DirectClient.builder("web")
        .issuer(tenant.issuer())
        .transport(tenant.transport())
        .build();
    var pending = MemoryAuthRequestStorage.create();
    var browser = Secret.of(Crypto.randomToken());
    var options = AuthorizeOptions.builder(callback).scope(Scope.of("openid")).build();

    var login = URI.create(client.authorize(pending, browser, options));
    var query = Form.parse(login.getRawQuery());
    String challenge = query.first("code_challenge");
    if (!"S256".equals(query.first("code_challenge_method"))
        || challenge == null || challenge.length() != 43
        || query.first("code_verifier") != null) {
      throw new AssertionError("Unexpected authorization URL");
    }

    var response = tenant.handle(HttpRequest.get(login));
    var location = response.headers().first("Location").orElseThrow();
    var result = client.callback(pending, browser, callback, location);
    if (result.token().idToken() == null) throw new AssertionError("Missing ID token");
    if (!"42".equals(client.userInfo(result.token(), null).get("sub"))) {
      throw new AssertionError("Wrong subject");
    }
    System.out.println("S256 exchange complete");
  }
}
```

Expect `S256 exchange complete`. The example checks the challenge method,
the challenge length and the absence of a verifier in the authorization
URL. It then requires an ID token from the exchange.

The UserInfo request sends the access token. When an ID token is
present, `userInfo` verifies it and compares the two subjects. This
example passed no nonce at authorization, so the second argument is
`null`. If your app sends a nonce, pass the original value from the
pending request.

The browser binding and registered callback must match across both calls.
The variable `browser` stands in for a secret tied to one browser session.
Preserve it across redirects and load it from that same session on return.
Keep the binding, authorization URL and callback query out of logs.

## Serve the BFF

If Udibo handles sign-in, [register the backend as a confidential
client](use-udibo.md#what-you-need). Set `AUTH_CALLBACK_URL` to the full
URL of the servlet's `/auth/callback` route. The public client test above
uses `/callback`.

`Bff.builder` takes the client, the callback URL, a session store and a store
for pending sign-ins. `BffServlet` serves `/auth/login`, `/auth/callback`,
`/auth/logout` and `/auth/session`; `BffServlet.urlPatterns` lists them for
registration.

```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.EncryptedCookieAuthRequestStorage;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.servlet.BffServlet;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;

public final class SignIn {
  public static Bff bff() {
    DirectClient client =
        DirectClient.builder(required("AUTH_CLIENT_ID"))
            .issuer(required("AUTH_ISSUER"))
            .clientSecret(Secret.of(required("AUTH_CLIENT_SECRET")))
            .build();
    EncryptedCookieAuthRequestStorage pending =
        EncryptedCookieAuthRequestStorage.builder(Secret.of(required("AUTH_REQUEST_SECRET")))
            .build();
    return Bff.builder(client, required("AUTH_CALLBACK_URL"), MemorySessionStore.create(), pending)
        .scope("openid profile read")
        .defaultReturnTo("/")
        .build();
  }

  public static void register(ServletContext context, Bff bff) {
    ServletRegistration.Dynamic servlet = context.addServlet("bff", new BffServlet(bff));
    servlet.addMapping(BffServlet.urlPatterns(bff).toArray(String[]::new));
  }

  private static String required(String name) {
    String value = System.getenv(name);
    if (value == null) {
      throw new IllegalStateException("missing " + name);
    }
    return value;
  }

  private SignIn() {}
}
```

`AUTH_REQUEST_SECRET` is a high-entropy secret your app generates, shared by
every instance and used by nothing else. It seals the pending sign-in into a
cookie, so a callback served by any instance completes it.

Choose the session store for your deployment:

- `MemorySessionStore` keeps sessions in this process. A restart signs
  everyone out, and other instances do not know the session. Use it for one
  process, tests and local development.
- `EncryptedCookieSessionStore` keeps the session sealed in the cookie, with a
  secret every instance shares. Sign-out cannot invalidate a copied cookie
  before it expires.
- A `SessionStore` of your own over a database or cache every instance shares.
  Check it with the `SessionStoreContract` JUnit interface from
  `udibo-oauth2-testing`.

Session and login-state cookies are `Secure` by default. Turn that off only
for local development over plain HTTP, with `BffCookieOptions` (see
[Environments](../../../docs/deploy-across-environments.md)).

The session's user comes from the ID token's claims. To add data from your own
database, or when the provider issues no ID token, pass a `ResolveUser` to
`resolveUser`.

## Protect your routes

`BffProtectFilter` from `udibo-oauth2-servlet` protects the routes it is
mapped to with `Bff.protect`: it reads the session cookie, refreshes the
access token when it is close to expiry, and checks it with your resource
server (see [Protect an API](protect-an-api.md)) and an optional scope. On
success it sets the cookies the session needs and your route reads the token
with `BffProtectFilter.token(request)`; otherwise it writes the refusal. It
never reads the request body, so your routes still can. A request with a
session cookie must carry the CSRF header (`x-csrf` by default).

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.servlet.BffProtectFilter;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;

public final class ProtectRoutes {
  public static <C extends Client, U extends User> void register(
      ServletContext context, Bff bff, ResourceServer<C, U> resource) {
    FilterRegistration.Dynamic api =
        context.addFilter(
            "session", BffProtectFilter.builder(bff, resource).scope(Scope.of("read")).build());
    api.addMappingForUrlPatterns(null, false, "/api/*");
  }

  private ProtectRoutes() {}
}
```

To decide yourself what to answer, call `Bff.protect(resource, request,
scope)` directly: it answers `Protected.Authenticated`, with the token and the
cookies to set, or `Protected.Respond`, with the refusal to send.

A scope says what the user let your app do, not which records the user owns;
check ownership in the route.

## Call it from the browser

On the same origin, read the session with a GET after the callback.
A request to `/auth/session` that carries a session cookie must include
the BFF's CSRF header by default. A cross-origin page needs a CORS
preflight to send the custom header. The sign-in form needs no such
header.

```html
<form action="/auth/login" method="post"><button>Sign in</button></form>
<output id="session">Checking sign-in…</output>
<script type="module">
  const status = document.getElementById("session");
  try {
    const response = await fetch("/auth/session", { headers: { "X-CSRF": "1" } });
    if (!response.ok) throw new Error("Session check failed");
    const { isAuthenticated } = await response.json();
    if (typeof isAuthenticated !== "boolean") throw new Error("Invalid session");
    status.textContent = isAuthenticated ? "Signed in" : "Signed out";
  } catch {
    status.textContent = "Could not check sign-in";
  }
</script>
```

A signed-out visitor gets `{ "isAuthenticated": false, "user": null }`.
A failed request leaves the session state unknown. Use the same header
when you call a route protected by the BFF and when the user chooses to
[sign out](#sign-out). Check authorization on the server for every
protected operation.

## When the API is a separate service

For a proxy mounted at `/remote-api`, send the CSRF header from the same
origin even on GET. For example, use
`await fetch("/remote-api/orders", { headers: { "x-csrf": "1" } })`.

When the API runs elsewhere, forward to it instead of checking tokens
in-process. `Bff.proxy` builds a `BffProxy` that reads the session, attaches
the access token server-side, and sends the call; `BffProxyServlet` serves it.
When the API answers `401 invalid_token` to a request without a body, it
refreshes and retries once. The target is fixed when you build the proxy, so
the browser cannot choose where the token goes.

```java
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffProxy;
import com.udibo.oauth2.bff.ProxyOptions;
import com.udibo.oauth2.servlet.BffProxyServlet;
import jakarta.servlet.ServletContext;

final class RemoteApi {
  static void register(ServletContext context, Bff bff) {
    BffProxy proxy =
        bff.proxy(
            "https://api.internal.example.com/api",
            ProxyOptions.DEFAULTS.withStripPrefix("/remote-api"));
    context.addServlet("remote-api", new BffProxyServlet(proxy)).addMapping("/remote-api/*");
  }

  private RemoteApi() {}
}
```

The proxy reads at most 1 MiB of the API's answer within 10 seconds by
default (`ProxyOptions.withMaxResponseBytes` and `withTimeout`), and the
servlet refuses a request body over 1 MiB with `413`.

## Sign out

`POST /auth/logout` ends the BFF session and revokes its refresh token at the
provider (best effort). To end the provider's session too, so the next
sign-in shows its form, turn on `rpInitiatedLogout(true)`; the BFF then
redirects to the provider's end-session endpoint. Providers that send
back-channel logout tokens can reach `/auth/backchannel` once you set
`backchannelLogout`.

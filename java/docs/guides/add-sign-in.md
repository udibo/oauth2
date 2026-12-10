# Sign users in with a backend-for-frontend

A backend-for-frontend (BFF) signs browser users in at an OpenID provider and
keeps their tokens on the server. The browser holds only an HttpOnly session
cookie; your backend turns it into the session's access token for each API
call. This guide serves the BFF's routes from a servlet container, protects
routes with it, and forwards calls to a separate API.

The provider can be Udibo, your own authorization server, or any provider
that speaks OAuth 2.0 and OpenID Connect.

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

## Serve the BFF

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

`Bff.protect` takes your resource server (see
[Protect an API](protect-an-api.md)), the request, and an optional scope. It
reads the session cookie, refreshes the access token when it is close to
expiry, and checks it. It answers `Protected.Authenticated`, with the token and
the cookies to set, or `Protected.Respond`, with the refusal to send. A
servlet filter in front of your routes turns that into a response. It reads
the request without its body, so your routes can still read it:

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.Protected;
import com.udibo.oauth2.servlet.ServletExchange;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InterruptedIOException;

public final class SessionFilter<C extends Client, U extends User> implements Filter {
  public static final String TOKEN = SessionFilter.class.getName() + ".token";

  private final Bff bff;
  private final ResourceServer<C, U> resource;
  private final Scope scope;

  public SessionFilter(Bff bff, ResourceServer<C, U> resource, Scope scope) {
    this.bff = bff;
    this.resource = resource;
    this.scope = scope;
  }

  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
      throws IOException, ServletException {
    HttpServletRequest request = (HttpServletRequest) req;
    HttpServletResponse response = (HttpServletResponse) res;
    try {
      Protected<C, U> decision =
          bff.protect(resource, ServletExchange.request(request, false, 0), scope);
      switch (decision) {
        case Protected.Authenticated<C, U> ok -> {
          ok.setCookies().forEach(cookie -> response.addHeader("Set-Cookie", cookie));
          request.setAttribute(TOKEN, ok.token());
          chain.doFilter(request, response);
        }
        case Protected.Respond<C, U> refused ->
            ServletExchange.write(refused.response(), response, false);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while reading the session");
    }
  }
}
```

A scope says what the user let your app do, not which records the user owns;
check ownership in the route.

## Call it from the browser

CSRF protection is on by default: a request that carries the session cookie
must also carry the `x-csrf` header, which a page on another site cannot send
without a CORS preflight. Sign-in is a form post, so it needs no header.

```html
<form action="/auth/login" method="post"><button>Sign in</button></form>
<script>
  const csrf = { "x-csrf": "1" };
  const session = await (await fetch("/auth/session", { headers: csrf })).json();
  const messages = await fetch("/api/messages", { headers: csrf });
  await fetch("/auth/logout", { method: "POST", headers: csrf });
</script>
```

`/auth/session` answers `{ "isAuthenticated": false, "user": null }` when
signed out, and the user's claims and session expiry when signed in.

## When the API is a separate service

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

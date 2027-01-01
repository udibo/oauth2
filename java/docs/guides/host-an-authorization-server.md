# Host an authorization server

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Run your own OAuth 2.0 and OpenID Connect authorization server inside your
Java app, when you want to own sign-in, consent and user data and issue
tokens to your own pages, your API and other clients.

If you only need users to sign in, a hosted provider such as Udibo saves you
running and patching this server; see
[Sign users in](add-sign-in.md). The two paths share the BFF and resource
server, so you can move between them.

`AuthorizationServer` is in the core artifact, `com.udibo:udibo-oauth2`.
`AuthorizationServerServlet` in `com.udibo:udibo-oauth2-servlet` serves it,
and the Spring Boot starter registers that servlet for you.

If you use Spring today, see
[Spring Authorization Server alternatives](https://www.udibo.com/docs/identity/compare/spring-authorization-server-alternatives).

## The pieces

| Piece                               | What it does                                                                              |
| ----------------------------------- | ----------------------------------------------------------------------------------------- |
| `Client` and `User`                 | Your client and user types                                                                |
| Stores (`ClientService`, `TokenStore`, `AuthorizationCodeService`, ...) | Persist clients, tokens and codes; you implement them over your database |
| `TokenPolicy`, `TokenGenerator`     | Decide scope and lifetimes, and mint token values; `DefaultTokenPolicy` and `TokenGenerator.opaque()` fit most apps |
| A services object (`GrantServices` and its subinterfaces) | Hands the server and its grants those stores                     |
| Grants                              | Which grant types the token endpoint accepts                                              |
| `UserAuthenticator`                 | Signs the user in for `/authorize`, with your sign-in pages                               |
| `AuthorizationServerServlet`        | Serves every endpoint                                                                     |

Each grant names the services it needs in its type. `AuthorizationCodeGrant`
needs `AuthorizationCodeGrantServices`, whose token store can redeem codes;
`RefreshTokenGrant` needs `RefreshTokenGrantServices`. Passing a grant to a
server whose services lack them fails to compile instead of failing a
request.

## Services over your stores

One record gathers the stores. The in-memory stores from
`udibo-oauth2-testing` fit development and tests; production implements the
same interfaces over a database. One small interface joins the token store
capabilities your grants need.

```java
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;

public final class AuthServices {
  public record AppClient(String id) implements Client {}

  public record AppUser(String id) implements User {}

  /** The token store capabilities this server's grants need. */
  public interface AppTokenStore
      extends AuthorizationCodeTokenStore<AppClient, AppUser>,
          RefreshTokenStore<AppClient, AppUser> {}

  public record Services(
      ClientService<AppClient, AppUser> clientService,
      AppTokenStore tokenService,
      AuthorizationCodeService<AppClient, AppUser> authorizationCodeService,
      TokenPolicy<AppClient, AppUser> tokenPolicy,
      TokenGenerator<AppClient, AppUser> tokenGenerator)
      implements AuthorizationCodeGrantServices<AppClient, AppUser>,
          RefreshTokenGrantServices<AppClient, AppUser> {}

  private AuthServices() {}
}
```

The token store is also a `TokenReader`, so a `ResourceServer` built over it
checks the tokens this server issues without introspection.

Implement each store over your database, and check it with the matching
contract interface from `udibo-oauth2-testing`, such as
`TokenStoreContract` and `AuthorizationCodeServiceContract`; the contracts
cover the races and edge cases a store must get right, such as a code
redeemed twice at once.

## Sign users in for `/authorize`

The server does not render pages. When a browser reaches `/authorize`, it
calls your `UserAuthenticator` with the request. Answer
`UserAuthentication.SignedIn` for a signed-in user, or
`UserAuthentication.Reply` with your sign-in page or a redirect to it,
carrying the authorize URL to come back to. Your sign-in page must check that
`return_to` is a local path before it redirects there: `ReturnTo.safe` does
that.

```java
import com.udibo.oauth2.AuthorizeAuthenticationRequest;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

public final class SignInPage<C extends Client, U extends User> implements UserAuthenticator<C, U> {
  /** Looks up the user your sign-in page signed in, from your session cookie. */
  public interface Sessions<U> {
    Optional<U> signedIn(HttpRequest request) throws Exception;
  }

  private final Sessions<U> sessions;

  public SignInPage(Sessions<U> sessions) {
    this.sessions = sessions;
  }

  @Override
  public UserAuthentication<U> authenticate(
      HttpRequest request, AuthorizeAuthenticationRequest<C> authentication) throws Exception {
    Optional<U> user = sessions.signedIn(request);
    if (user.isPresent()) {
      return UserAuthentication.SignedIn.of(user.get());
    }
    URI uri = request.uri();
    String back = uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
    String location = "/login?return_to=" + URLEncoder.encode(back, StandardCharsets.UTF_8);
    return new UserAuthentication.Reply<>(
        HttpResponse.of(302, HttpHeaders.of("Location", location), new byte[0]));
  }
}
```

`AuthorizeAuthenticationRequest` carries what the request asks of the
sign-in, such as `prompt=login` and `max_age`. When the user signed in for
this request, answer `SignedIn.withAuthentication(context, true)`; the server
checks it before it issues a code. `withActor` names someone acting as the
user, such as a support person: the access token names them in `act` and no
refresh token is issued. Your code store must keep the code's actor, and the
`AuthorizationCodeServiceContract` fixture's actor support checks it. A
consent given while someone acts as the user is the actor's, so never
remember it as the user's.

The `udibo-oauth2-identity` artifact supplies the sign-in itself: passwords,
MFA, passkeys, sign-in links, external providers and password migration.

A consent step is a second hook, `ConsentHandler`. Leave it out for your own
first-party clients; add it before third-party clients can ask for access.

## Build and serve the server

Turn on the grants you use with `grant`, then serve the server. A services
type must satisfy every grant you add; one interface that joins the grants'
services, and narrows `tokenService()` to a store that does both, says so
once.
`AuthorizationServerServlet` answers `/authorize`, `/token`, `/revoke`,
`/introspect`, the metadata documents and, with signing keys, `/userinfo` and
`/jwks`; `AuthorizationServerServlet.urlPatterns()` lists them.

```java
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.servlet.AuthorizationServerServlet;
import jakarta.servlet.ServletContext;

public final class OAuth2Endpoints {
  /** A token store both grants can use. */
  public interface CodeAndRefreshStore<C extends Client, U extends User>
      extends AuthorizationCodeTokenStore<C, U>, RefreshTokenStore<C, U> {}

  /** Services for both grants; the {@code Services} record above can implement this one. */
  public interface CodeAndRefreshServices<C extends Client, U extends User>
      extends AuthorizationCodeGrantServices<C, U>, RefreshTokenGrantServices<C, U> {
    @Override
    CodeAndRefreshStore<C, U> tokenService();
  }

  public static <C extends Client, U extends User> void register(
      ServletContext context,
      CodeAndRefreshServices<C, U> services,
      UserAuthenticator<C, U> signIn) {
    AuthorizationServer<C, U, CodeAndRefreshServices<C, U>> server =
        AuthorizationServer.<C, U, CodeAndRefreshServices<C, U>>builder(
                AuthorizationServerContext.builder(services)
                    .issuer("https://auth.example.com")
                    .build())
            .grant(AuthorizationCodeGrant.<C, U>builder().allowRefreshToken(true).build())
            .grant(RefreshTokenGrant.<C, U>builder().build())
            .build();
    context
        .addServlet("oauth2", new AuthorizationServerServlet<>(server, signIn, null))
        .addMapping(AuthorizationServerServlet.urlPatterns().toArray(String[]::new));
  }

  private OAuth2Endpoints() {}
}
```

With Spring Boot, declare the `AuthorizationServer` and `UserAuthenticator`
(and, if you have one, `ConsentHandler`) as beans; the starter registers the
servlet at the same paths. Run the [Spring Boot registration check](spring-boot.md)
to verify the mapping. In a servlet container without the starter, use the
[Jakarta Servlet routing check](jakarta-servlet.md).

The client credentials, device authorization (RFC 8628), password and token
exchange (RFC 8693) grants turn on the same way, each with its own builder.

## Test client credentials in Java

A service-to-service call can use the
[client credentials grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4)
when the caller is a confidential application acting on its own behalf.
Register a distinct client for a reporting worker and allow only the
scope it needs. `DirectClient.clientCredentialsToken` submits the
request to the issuer's token endpoint without a browser.

Check the worker with an [in-process issuer](testing.md#test-an-app-that-signs-in-with-udibo).
This fixture knows both the read and write scopes. Only read is
registered for the worker. It generates a temporary credential for
the test.

In an empty Java 21 project with Gradle 9, create an empty
`settings.gradle.kts` and save this as `build.gradle.kts`.

```kotlin
plugins { java }
repositories { mavenCentral() }
dependencies {
  implementation(platform("com.udibo:udibo-oauth2-bom:0.14.0"))
  implementation("com.udibo:udibo-oauth2")
  testImplementation("com.udibo:udibo-oauth2-testing")
}

tasks.register<JavaExec>("checkService") {
  classpath = sourceSets["test"].runtimeClasspath
  mainClass.set("ServiceCheck")
}
```

Save this as `src/test/java/ServiceCheck.java`. Run `gradle checkService`.

```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.testing.FakeTenant;
import com.udibo.oauth2.testing.FakeTenantClient;
import java.util.List;

public final class ServiceCheck {
  public static void main(String[] args) throws Exception {
    var tenant = FakeTenant.builder("https://issuer.example").build();
    var secret = Secret.of(Crypto.randomToken());
    String read = "identity:organizations:read";
    String write = "identity:organizations:write";
    tenant.addClient(FakeTenantClient.builder("reports")
        .secret(secret)
        .grants(GrantType.Standard.CLIENT_CREDENTIALS)
        .scopes(List.of(read))
        .build());

    var client = DirectClient.builder("reports")
        .issuer(tenant.issuer())
        .clientSecret(secret)
        .transport(tenant.transport())
        .build();
    var token = client.clientCredentialsToken(Scope.of(read));
    if (!Scope.of(read).equals(token.scope())) throw new AssertionError("Wrong scope");
    try {
      client.clientCredentialsToken(Scope.of(write));
      throw new AssertionError("Unexpected write grant");
    } catch (UpstreamOAuth2Exception error) {
      if (error.code() != ErrorCode.Standard.INVALID_SCOPE) throw error;
    }
    System.out.println("Read granted. Write refused.");
  }
}
```

Expect `Read granted. Write refused.` The first call checks the scope
in the response. The second must fail with `invalid_scope`. A missing
credential or an unreachable endpoint would fail the test.

When evaluating an upgrade, [check the Java release](../stability.md#check-a-java-release)
and rerun `gradle checkService` with the new BOM. Check both outcomes again.

For deployment, keep the worker credential in secret storage and
[check the token and scope on each API route](protect-an-api.md).
To test the HTTP route itself, [send a request to a Spring Boot
issuer](spring-boot.md).

A worker can receive a successful token response and still fail on a
provider-specific field. Check the standard grant first. If the worker
needs extra data, find out whether the issuer returns it in the token
response or in a separate API call. A token response field does not
automatically become a claim in the access token.
[Check a custom token response field in Spring Boot](spring-boot.md#check-a-custom-token-response-field)
for an example with a default and a rejected value.

## Turn on OpenID Connect

If OAuth metadata returns `200` and OpenID Connect discovery returns
`404`, check whether the issuer has signing keys. You can
[compare the two responses](../../README.md#check-a-java-oauth2-server-in-20-lines)
in memory before checking your servlet routes.

Give the server signing keys and it issues ID tokens, serves UserInfo and
publishes its JWKS. Generate a key with the CLI, keep it in your secret
manager, and load it at startup:

```sh
udibo-oauth2 oidc keygen > signing-key.json
```

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.SigningKeyProvider;
import com.udibo.oauth2.StaticSigningKeyProvider;
import java.util.List;

final class Keys {
  static SigningKeyProvider fromEnvironment() {
    Secret jwk = Secret.of(System.getenv("OIDC_SIGNING_KEY"));
    return new StaticSigningKeyProvider(List.of(SigningKey.fromJwk(jwk)));
  }

  private Keys() {}
}
```

Pass the provider to `AuthorizationServer.Builder.signingKeys`, and call
`requireOidc(true)` to refuse authorization requests without `openid`.
`udibo-oauth2 oidc rotate` replaces the key and keeps the old one published
until the tokens it signed expire; `RotatingSigningKeyProvider` serves both.
`userClaims` adds profile claims to ID tokens and UserInfo; keep it free of
side effects, because the token endpoint calls it before the token is saved.
To issue JWT access tokens (RFC 9068) instead of opaque ones, use
`JwtTokenGenerator` as the services' token generator.

## Bind authorization codes to a DPoP key

With DPoP enabled, send one optional `dpop_jkt` on the authorization
request (RFC 9449 §10). Use the unpadded base64url SHA-256 JWK thumbprint.
Malformed or repeated values yield `invalid_request`. The code store must
retain `AuthorizationCode.dpopJkt()` through save and lookup. A bound code
requires a proof from that key at exchange. A missing or different key yields
`invalid_grant`. With DPoP disabled the server ignores the parameter.
To test a custom store, override `supportsDpopJkt()` to return `true` in your
`AuthorizationCodeServiceContract` test.

## Before you deploy

- Replace every in-memory store with one over a shared database, and run its
  contract interface in your tests.
- Serve over HTTPS, and register exact redirect URIs for each client.
- Keep PKCE required and confidential clients' secrets on servers.
- Rotate signing keys on a schedule with `oidc rotate`.
- Read the shared [deployment guide](../../../docs/production-deployment.md)
  and [checklist](../../../docs/hardening-checklist.md).

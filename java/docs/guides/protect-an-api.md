# Protect an API

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

A resource server accepts access tokens and answers only the requests they
allow. This guide builds a Spring Boot API that checks tokens from your
issuer, requires a scope per route, and reads who called. The same server
works without Spring through the `OAuth2Filter` servlet filter, or without
any framework through `ResourceServer.authenticate`.

You need the issuer's URL and the audience your API's tokens carry. With
Udibo, the issuer is your tenant's issuer and the audience is the API's
identifier; with your own authorization server, they are what you configured
there.

A Spring Boot API depends on `com.udibo:udibo-oauth2-spring-boot-starter`, and
a plain servlet application on `com.udibo:udibo-oauth2-servlet`, both from
Maven Central (see [Install](../../README.md#install) for the BOM).

## With Spring Boot

For an API that only accepts bearer tokens, set the issuer and audience.
The starter creates a `JwksTokenReader` for JWT access tokens (RFC 9068)
and a `ResourceServer` that uses it. If the application declares no
`SecurityFilterChain`, the starter also supplies a stateless chain that
requires a valid token on every route and disables CSRF protection.

If you also serve browser pages, [give the API a separate chain](#test-jwt-audience-and-scope-in-spring-boot).
Keep CSRF protection on routes that use cookies.

```properties
udibo.oauth2.resource-server.issuer=https://auth.example.com
udibo.oauth2.resource-server.audience=https://api.example.com
```

A request without a token, or with an unknown or expired one, is answered
with `401` and a `WWW-Authenticate` challenge (RFC 6750). A controller reads
the accepted token from the `Authentication`; the starter's client and user
types are `TokenClient` (the `client_id` claim) and `TokenUser` (the `sub`
claim).

```java
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.spring.OAuth2TokenAuthentication;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {
  @GetMapping("/api/me")
  public Map<String, Object> me(Authentication authentication) {
    Token<?, ?> token = ((OAuth2TokenAuthentication) authentication).token();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("client", token.client().id());
    User user = token.user();
    if (user != null) {
      body.put("user", user.id());
    }
    body.put("scope", token.scope() == null ? "" : token.scope().toString());
    return body;
  }
}
```

## Test JWT audience and scope in Spring Boot

A JWT can have a valid signature and still belong to another API. Test
both the audience and the scope before connecting a new issuer. This
Spring Boot 4 example starts a notes API on a free loopback port. A
local issuer signs temporary access tokens. No live account is needed.

The test supplies its own `TokenReader` to keep discovery and key
retrieval in memory. The starter creates the resource server. The app
declares two Spring Security filter chains. Spring uses the first one
that matches each request.

1. `api` matches only `/notes`. It accepts bearer tokens and requires
   `notes:read`. It uses no login session.
2. `pages` covers everything else. It keeps CSRF protection and sends
   visitors who need to sign in to `/login`.

The JDK client checks both routes without following redirects. The
login page is a placeholder. This test stops before sign-in.

| Request | Result | Reason |
| --- | --- | --- |
| `GET /notes` without a token | 401 | The API requires a bearer token. |
| `GET /notes` for the calendar audience with `notes:read` | 401 `invalid_token` | This token belongs to the calendar API. |
| `GET /notes` for the notes audience with `notes:write` | 403 `insufficient_scope` | This API requires the separate `notes:read` scope. |
| `GET /notes` for the notes audience with `notes:read` | 200 | The controller returns the first note. |
| `GET /profile` with the same API token | 302 | The page requires a browser login. |
| `POST /profile` without a CSRF token | 403 | The page chain refuses the request. |

In an empty Java 21 project with Gradle 9, create an empty
`settings.gradle.kts` and save this as `build.gradle.kts`.

```kotlin
plugins { application }
repositories { mavenCentral() }
dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:4.2.0"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation(platform("com.udibo:udibo-oauth2-bom:0.12.1"))
    implementation("com.udibo:udibo-oauth2-spring-boot-starter")
    implementation("com.udibo:udibo-oauth2-testing")
}
application { mainClass.set("ApiCheck") }
```

Save this as `src/main/java/ApiCheck.java` and run `gradle run`.

```java
import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.spring.TokenClient;
import com.udibo.oauth2.spring.TokenUser;
import com.udibo.oauth2.spring.UdiboAuthorization;
import com.udibo.oauth2.spring.UdiboResourceServerConfigurer;
import com.udibo.oauth2.testing.FakeTenant;
import com.udibo.oauth2.testing.FakeTenantClient;
import com.udibo.oauth2.testing.FakeTenantTokenRequest;
import com.udibo.oauth2.testing.FakeTenantUser;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootConfiguration(proxyBeanMethods = false)
@EnableAutoConfiguration
@RestController
public class ApiCheck {
  private static final String API = "https://notes.example";
  private static final FakeTenant ISSUER = FakeTenant.builder("https://id.example").build();

  @Bean
  TokenReader<TokenClient, TokenUser> tokens() {
    return JwksTokenReader.<TokenClient, TokenUser>builder(ISSUER.issuer(), API)
        .transport(ISSUER.transport())
        .client(c -> c.get("client_id") instanceof String id ? new TokenClient(id) : null)
        .user(c -> c.get("sub") instanceof String sub ? new TokenUser(sub) : null)
        .build();
  }

  @Bean
  @Order(1)
  SecurityFilterChain api(HttpSecurity http, ResourceServer<?, ?> server) throws Exception {
    return http.securityMatcher("/notes")
        .authorizeHttpRequests(r -> r.anyRequest().access(UdiboAuthorization.scope(server, "notes:read")))
        .csrf(csrf -> csrf.disable()) // Only this stateless bearer route.
        .with(new UdiboResourceServerConfigurer(), Customizer.withDefaults())
        .build();
  }

  @Bean
  @Order(2)
  SecurityFilterChain pages(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(r -> r.requestMatchers("/login").permitAll()
            .anyRequest().authenticated())
        .exceptionHandling(e -> e.authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login")))
        .build();
  }

  @GetMapping("/login")
  String login() {
    return "The test stops here";
  }

  @GetMapping("/profile")
  String profile() {
    return "profile";
  }

  @GetMapping("/notes")
  String notes() {
    return "first note";
  }

  static Secret token(String client, String audience, String scope) throws Exception {
    ISSUER.addClient(FakeTenantClient.builder(client)
        .accessTokenFormat(AccessTokenFormat.JWT)
        .audience(audience)
        .build());
    return ISSUER.issueAccessToken(new FakeTenantTokenRequest(client, "42", null, scope));
  }

  static void check(HttpClient http, URI url, Secret token, int expected) throws Exception {
    var request = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(10));
    if (token != null) request.header("Authorization", "Bearer " + token.expose());
    var response = http.send(request.GET().build(), HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != expected
        || (expected == 200 && !"first note".equals(response.body()))) {
      throw new AssertionError("Expected " + expected + ", got " + response.statusCode());
    }
    if (expected != 200) {
      String challenge = response.headers().firstValue("WWW-Authenticate").orElseThrow();
      String reason = token == null ? "Bearer" :
          (expected == 403 ? "insufficient_scope" : "invalid_token");
      if (!challenge.contains(reason)) throw new AssertionError("Wrong challenge");
    }
    System.out.println(expected);
  }

  static void checkPage(HttpClient http, URI profile, Secret apiToken) throws Exception {
    var page = HttpRequest.newBuilder(profile).timeout(Duration.ofSeconds(10))
        .header("Authorization", "Bearer " + apiToken.expose()).GET().build();
    var redirect = http.send(page, HttpResponse.BodyHandlers.discarding());
    if (redirect.statusCode() != 302 || !profile.resolve("/login").equals(
        profile.resolve(redirect.headers().firstValue("Location").orElseThrow()))) {
      throw new AssertionError("Expected a redirect to /login");
    }
    var post = HttpRequest.newBuilder(profile).timeout(Duration.ofSeconds(10))
        .POST(HttpRequest.BodyPublishers.noBody()).build();
    var denied = http.send(post, HttpResponse.BodyHandlers.discarding());
    if (denied.statusCode() != 403) throw new AssertionError("Expected a CSRF refusal");
    System.out.println("302 403");
  }

  public static void main(String[] args) throws Exception {
    ISSUER.addUser(FakeTenantUser.builder("42", "ada").build());
    try (var app = SpringApplication.run(ApiCheck.class,
            "--server.address=127.0.0.1", "--server.port=0",
            "--spring.main.banner-mode=off", "--logging.level.root=ERROR");
        var http = HttpClient.newHttpClient()) {
      String port = app.getEnvironment().getRequiredProperty("local.server.port");
      var url = URI.create("http://127.0.0.1:" + port + "/notes");
      check(http, url, null, 401);
      check(http, url, token("calendar", "https://calendar.example", "notes:read"), 401);
      check(http, url, token("author", API, "notes:write"), 403);
      var reader = token("reader", API, "notes:read");
      check(http, url, reader, 200);
      checkPage(http, url.resolve("/profile"), reader);
    }
  }
}
```

Expect `401`, `401`, `403` and `200` on separate lines, then `302 403`
for the page requests. Each API refusal checks the bearer challenge.
If an unauthenticated `GET /notes` redirects to a login page, check the
order of the chains and the API path in `securityMatcher`.

In deployment, use HTTPS. Remove the test issuer and reader and set the
[real issuer and API audience](#with-spring-boot). A reader bean takes
precedence over the starter's configuration. Replace the placeholder
with your own login handler.

For a browser client, [check the sign-in](add-sign-in.md#test-server-side-pkce-in-java)
separately. Completing sign-in does not prove that a token belongs to
this API or grants the requested operation.

## Require a scope per route

The following chain is for a standalone bearer API. It applies to
every route. In an app with browser pages, put the authorization rules
inside the [matched API chain](#test-jwt-audience-and-scope-in-spring-boot)
and keep a separate chain for the pages.

`UdiboAuthorization.scope` checks the token's scope and, when it is missing,
answers `403` with an `insufficient_scope` challenge naming the scope, as the
resource server does. `UdiboAuthorization.require` takes `RequireConditions`
for roles, permissions or an organization from the token's authorization
claims. `UdiboResourceServerConfigurer` adds the token filter and the error
answers to your chain.

```java
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.spring.UdiboAuthorization;
import com.udibo.oauth2.spring.UdiboResourceServerConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class ApiSecurity {
  @Bean
  SecurityFilterChain routes(HttpSecurity http, ResourceServer<?, ?> server) throws Exception {
    http.authorizeHttpRequests(
            requests ->
                requests
                    .requestMatchers("/api/public")
                    .permitAll()
                    .requestMatchers("/api/items/new")
                    .access(UdiboAuthorization.scope(server, "write"))
                    .anyRequest()
                    .authenticated())
        // A bearer-token API keeps no cookies, so there is no session for CSRF to ride.
        .csrf(csrf -> csrf.disable())
        .with(new UdiboResourceServerConfigurer(), Customizer.withDefaults());
    return http.build();
  }
}
```

A token's scope says what the user let the client do; it does not say the
user owns a given record. Check ownership in your controller.

## Check opaque tokens by introspection

When the issuer hands out opaque access tokens, or you want revocation to
take effect at once, ask the issuer about each token (RFC 7662) with
`IntrospectionTokenReader`. Your API authenticates to the introspection
endpoint as a client of its own, through a `DirectClient`. Declare the reader
as a bean and leave out the `issuer` and `audience` properties; the starter
builds the resource server over your reader.

```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.IntrospectionTokenReader;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.spring.TokenClient;
import com.udibo.oauth2.spring.TokenUser;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class Introspection {
  @Bean
  TokenReader<TokenClient, TokenUser> tokenReader() {
    DirectClient introspector =
        DirectClient.builder("my-api")
            .issuer("https://auth.example.com")
            .clientSecret(Secret.of(System.getenv("INTROSPECTION_SECRET")))
            .build();
    return IntrospectionTokenReader.<TokenClient, TokenUser>builder(introspector)
        .client(claims -> claims.get("client_id") instanceof String id ? new TokenClient(id) : null)
        .user(claims -> claims.get("sub") instanceof String sub ? new TokenUser(sub) : null)
        .build();
  }
}
```

The reader asks on every request, so a revoked token stops working at once. If
the issuer's load matters, `cacheTtl(Duration.ofSeconds(30))` on the builder reuses an active answer for up to the
time you set, at most five minutes and never past the token's `exp`. For that
long, a token that was revoked, or whose user lost a permission, still works.

`CombinedTokenReader` tries a JWT reader first and
falls back to introspection for tokens that are not JWTs.

## Without Spring

`OAuth2Filter` is a Jakarta Servlet filter over a `ResourceServer`. Build the
reader yourself, with projections that map a token's claims to your own
client and user types, and register the filter in front of the routes it
guards. A request it admits carries the verified token, which
`OAuth2Filter.token(request)` returns; a refused one is answered with its
`401` or `403` and the challenge before your servlet runs.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import com.udibo.oauth2.servlet.OAuth2Filter;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;

public final class ApiFilter {
  public record ApiClient(String id) implements Client {}

  public record ApiUser(String id) implements User {}

  public static void register(ServletContext context) {
    JwksTokenReader<ApiClient, ApiUser> reader =
        JwksTokenReader.<ApiClient, ApiUser>builder(
                "https://auth.example.com", "https://api.example.com")
            .client(claims -> claims.get("client_id") instanceof String id ? new ApiClient(id) : null)
            // A client-credentials token names the client as its subject.
            .user(
                claims ->
                    claims.get("sub") instanceof String sub && !sub.equals(claims.get("client_id"))
                        ? new ApiUser(sub)
                        : null)
            .build();
    ResourceServer<ApiClient, ApiUser> server =
        ResourceServer.builder(reader).realm("Example API").build();
    OAuth2Filter<ApiClient, ApiUser> filter =
        OAuth2Filter.builder(server)
            .require(RequireConditions.builder().scope(Scope.of("profile")).build())
            .build();
    FilterRegistration.Dynamic registration = context.addFilter("oauth2", filter);
    registration.addMappingForUrlPatterns(null, false, "/api/*");
  }

  private ApiFilter() {}
}
```

## Without a framework

`ResourceServer` works on the library's own `HttpRequest`, so any framework
can use it. `authenticate` reads the token from the `Authorization` header
(or a form body, when allowed) and checks an optional scope; a refusal is an
`OAuth2Exception` whose `status()` and `headers()` carry the `401` or `403`
and its challenge, and whose `toOAuth2Json()` is the body.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;

public final class Hello {
  public static <C extends Client, U extends User> HttpResponse handle(
      ResourceServer<C, U> server, HttpRequest request) throws Exception {
    try {
      Token<C, U> token = server.authenticate(request, Scope.of("profile"));
      return HttpResponse.of(200, HttpHeaders.EMPTY, "hello " + token.client().id());
    } catch (OAuth2Exception refused) {
      HttpHeaders headers =
          HttpHeaders.of(refused.headers().map()).toBuilder()
              .set("Content-Type", OAuth2Exception.OAUTH2_MEDIA_TYPE)
              .build();
      return HttpResponse.of(refused.status(), headers, refused.toOAuth2JsonBytes());
    }
  }

  private Hello() {}
}
```

## Check an MCP access token in Java

For a remote MCP endpoint, use `JwksTokenReader` to verify a JWT access
token and `ResourceServer` to require the scope for that request.
Configure the reader with the trusted issuer and the complete resource
URL. A token for `https://notes.example.com` alone must fail at
`https://notes.example.com/mcp`.

Your application publishes [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1)
and adds its URL to the Bearer challenge. The metadata document's
`resource` must be the same URL the client called. [Run the Java HTTP check](testing.md#test-an-mcp-endpoint-with-oauth-in-java)
to see what a client receives before sign-in and why an authenticated
user can still be refused.

Pass the verified identity to your MCP implementation. Check that user’s
permission for each tool and team before dispatch. Use the
[MCP discovery guide](https://www.udibo.com/docs/identity/mcp-oauth-discovery#check-the-challenge-and-metadata-without-credentials)
for a separate client-side check.

## Test it

Build the server over a `TokenReader` of your own in tests, so no issuer is
needed, and call your routes in-process. The
[`api-service` example](../../examples/README.md#api-service) starts the
service against a stand-in authorization server and calls every route.

## When the API is a separate service

A browser app should not hold access tokens. Its backend-for-frontend keeps
them and either checks them in-process with the routes above or forwards calls
to a separate API with the session's token attached, through `BffProxy`.

## Also see

- [`api-service` example](../../examples/README.md#api-service): this guide's
  introspection setup as a runnable service.
- DPoP-bound tokens: `ResourceServer.Builder.dpop`. Without it a bound token
  sent as `Bearer` is refused; `acceptBoundTokensAsBearer(true)` turns that
  off for an API that cannot check proofs yet.
- Answering errors as Problem Details (RFC 9457): `OAuth2Filter.Builder.errorFormat`.

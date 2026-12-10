# Protect an API

A resource server accepts access tokens and answers only the requests they
allow. This guide builds a Spring Boot API that checks tokens from your
issuer, requires a scope per route, and reads who called. The same server
works without Spring through the `OAuth2Filter` servlet filter, or without
any framework through `ResourceServer.authenticate`.

You need the issuer's URL and the audience your API's tokens carry. With
Udibo, the issuer is your tenant's issuer and the audience is the API's
identifier; with your own authorization server, they are what you configured
there.

The artifacts are not published yet (see
[#724](https://github.com/udibo/oauth2/issues/724)). Once they are, a Spring
Boot API depends on `com.udibo:udibo-oauth2-spring-boot-starter`, and a plain
servlet application on `com.udibo:udibo-oauth2-servlet`.

## With Spring Boot

Set the issuer and audience, and the starter builds a `JwksTokenReader` that
verifies JWT access tokens (RFC 9068) against the issuer's published keys, the
`ResourceServer` over it, and a security chain that requires a valid token on
every route:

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

## Require a scope per route

Declare your own `SecurityFilterChain` to choose what each route needs.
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

The reader asks on every request; cache answers until the token's `exp` if
the issuer's load matters. `CombinedTokenReader` tries a JWT reader first and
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

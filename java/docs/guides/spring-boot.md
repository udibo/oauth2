# Run an OAuth2 authorization server in Spring Boot

If the application accepts tokens from another issuer, start with
[API protection](protect-an-api.md). For browser sign-in at an existing
issuer, use a [backend for frontend](add-sign-in.md).

To issue tokens in a [Spring Boot](https://docs.spring.io/spring-boot/reference/web/servlet.html)
servlet application, declare an `AuthorizationServer` and a
`UserAuthenticator` as beans. The starter registers the OAuth endpoints
when it finds both. Here a worker authenticates with client credentials.
The authenticator refuses interactive sign-in.

## Set up a local token request

Use a clean Java 21 project with Gradle 9. Create an empty
`settings.gradle.kts` and save this as `build.gradle.kts`.

```kotlin
plugins { application }
repositories { mavenCentral() }
dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:4.2.0"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation(platform("com.udibo:udibo-oauth2-bom:0.2.0"))
    implementation("com.udibo:udibo-oauth2-spring-boot-starter")
    implementation("com.udibo:udibo-oauth2-testing")
}
application { mainClass.set("SpringIssuer") }
```

Save the program as `src/main/java/SpringIssuer.java`. Run `gradle run`.
Spring Boot listens on a free loopback port. The application registers a
temporary client, sends a form to the token endpoint and discards the
response body. It prints only the response status.

```java
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;

@SpringBootConfiguration(proxyBeanMethods = false)
@EnableAutoConfiguration
public class SpringIssuer {
  record Worker(String id, Set<GrantType> grants) implements Client {}

  private static final Secret SECRET = Secret.of(UUID.randomUUID().toString());

  @Bean
  AuthorizationServer<Worker, User, MemoryAuthorizationServer.Services<Worker, User>> issuer() {
    var worker = new Worker("reports", Set.of(GrantType.Standard.CLIENT_CREDENTIALS));
    return MemoryAuthorizationServer.<Worker, User>builder()
        .issuer("https://issuer.example")
        .client(worker, SECRET, null)
        .authorizationCode(false)
        .refreshToken(false)
        .deviceCode(false)
        .build()
        .server();
  }

  @Bean
  UserAuthenticator<Worker, User> signIn() {
    return (request, auth) -> new UserAuthentication.Reply<>(
        com.udibo.oauth2.http.HttpResponse.of(401, HttpHeaders.EMPTY, "Sign in required"));
  }

  public static void main(String[] args) throws Exception {
    try (var app = SpringApplication.run(SpringIssuer.class,
            "--server.address=127.0.0.1", "--server.port=0",
            "--spring.main.banner-mode=off", "--logging.level.root=ERROR",
            "--udibo.oauth2.authorization-server.path=/oauth2");
        var client = HttpClient.newHttpClient()) {
      String port = app.getEnvironment().getRequiredProperty("local.server.port");
      var endpoint = URI.create("http://127.0.0.1:" + port + "/oauth2/token");
      var form = HttpRequest.BodyPublishers.ofString("grant_type=client_credentials");
      var request = HttpRequest.newBuilder(endpoint)
          .timeout(Duration.ofSeconds(10))
          .header("Content-Type", "application/x-www-form-urlencoded")
          .header("Authorization", BasicAuth.encode("reports", SECRET))
          .POST(form)
          .build();
      int status = client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
      if (status != 200) throw new AssertionError("Token request returned " + status);
      System.out.println(status);
    }
  }
}
```

Expect `200`. The sample uses HTTP only on loopback. Its configured issuer
is the public origin a client would use in deployment. The memory fixture
advertises token URLs under `/oauth2`.

## What does the client receive?

The route test discards the response body. It proves the request
reached the token endpoint and returned HTTP 200. To check a grant
from the caller's side, [test the Java client with read and write
scopes](host-an-authorization-server.md#test-client-credentials-in-java).

For a standard [OAuth token response](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1),
`DirectClient.clientCredentialsToken` returns a
[`ClientToken`](../../core/src/main/java/com/udibo/oauth2/ClientToken.java).
The type exposes the access token, token type, optional refresh and ID
tokens, scope and expiry. It has no field for arbitrary response
parameters. If a provider supplies custom fields your worker depends
on, verify that contract separately. Never log the complete response.

## Why does the token route give a 404?

Check the two bean types and the servlet path. The default mapping serves
`/token` at the root. With `udibo.oauth2.authorization-server.path=/oauth2`,
the servlet handles `/oauth2/*`. Leave the trailing slash off the property.
It changes routing. Your server configuration still needs to advertise
the matching public endpoint URLs.

Reserve the prefix for OAuth endpoints. The starter's Spring Security
chain allows those requests through without a CSRF token, and each
endpoint enforces its protocol checks. Keep login, consent and other
browser forms on separate routes with their own CSRF protection.

Before deployment, use HTTPS, persistent stores and a managed client secret.
[Configure the grants and consent flow](host-an-authorization-server.md)
before accepting user logins. Without Spring Boot, use the
[Jakarta Servlet registration example](jakarta-servlet.md).

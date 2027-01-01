# Run an OAuth2 authorization server in Spring Boot

If the application accepts tokens from another issuer, start with
[API protection](protect-an-api.md). For browser sign-in at an existing
issuer, use a [backend for frontend](add-sign-in.md).

To issue tokens in a [Spring Boot](https://docs.spring.io/spring-boot/reference/web/servlet.html)
servlet application, declare an `AuthorizationServer` and a
`UserAuthenticator` as beans. The starter registers the OAuth endpoints
when it finds both. Here a worker authenticates with client credentials.
The authenticator refuses interactive sign-in. The caller checks the
standard response and [tests an optional field](#check-a-custom-token-response-field)
using the same JSON reader.

## Set up a local token request

Use a clean Java 21 project with Gradle 9. Create an empty
`settings.gradle.kts` and save this as `build.gradle.kts`.

```kotlin
plugins { application }
repositories { mavenCentral() }
dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:4.2.0"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation(platform("com.udibo:udibo-oauth2-bom:0.14.1"))
    implementation("com.udibo:udibo-oauth2-spring-boot-starter")
    implementation("com.udibo:udibo-oauth2-testing")
}
application { mainClass.set("SpringIssuer") }
```

Save the program as `src/main/java/SpringIssuer.java`. Run `gradle run`.
Spring Boot listens on a free loopback port. The application registers a
temporary client and sends a form to the token endpoint. The test reads
the response in memory and prints only the status.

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
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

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

  static String reportFormat(ObjectNode response) {
    var format = response.get("report_format");
    if (format == null) return "json";
    if (format.isString() && Set.of("csv", "json").contains(format.stringValue())) {
      return format.stringValue();
    }
    throw new IllegalArgumentException("Unsupported report format");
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
      var response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
      int status = response.statusCode();
      if (status != 200) throw new AssertionError("Token request returned " + status);

      var mapper = JsonMapper.builder().build();
      if (!(mapper.readTree(response.body()) instanceof ObjectNode token)
          || !"Bearer".equalsIgnoreCase(token.path("token_type").stringValue())
          || !token.path("access_token").isString()
          || token.path("access_token").stringValue().isBlank()) {
        throw new AssertionError("Expected a bearer token");
      }
      if (!reportFormat(token).equals("json")) throw new AssertionError("Wrong default");

      // Synthetic response fields only. Keep the real access token out of fixtures.
      var fields = mapper.createObjectNode().put("report_format", "csv").put("extra", true);
      if (!reportFormat(fields).equals("csv")) throw new AssertionError("Wrong format");
      try {
        reportFormat(fields.put("report_format", 1));
        throw new AssertionError("Expected a malformed field to be refused");
      } catch (IllegalArgumentException expected) {
        // The application recognizes the field but requires a supported string.
      }
      System.out.println(status);
    }
  }
}
```

Expect `200`. The sample uses HTTP only on loopback. Its configured issuer
is the public origin a client would use in deployment. The memory fixture
advertises token URLs under `/oauth2`.

## What does the client receive?

The route test checks for a nonempty bearer token before printing the
status. To check a grant
from the caller's side, [test the Java client with read and write
scopes](host-an-authorization-server.md#test-client-credentials-in-java).

For a standard [OAuth token response](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1),
`DirectClient.clientCredentialsToken` returns a
[`ClientToken`](../../core/src/main/java/com/udibo/oauth2/ClientToken.java).
The type exposes the access token, token type, optional refresh and ID
tokens, scope and expiry. It has no field for arbitrary response
parameters. If all you need are standard fields, let the client process
the response and ignore extensions it doesn't recognize.

## Check a custom token response field

Suppose the worker and its issuer agree on an optional `report_format`
field. The worker needs to select a parser. It still needs a valid
access token and permission to read reports.

| Input | Expected result |
| --- | --- |
| Real response from the local issuer, field absent | Use the agreed default, JSON |
| Synthetic `"report_format": "csv"` with an unrelated field | Select CSV and ignore the extra field |
| Synthetic `"report_format": 1` | Reject the invalid value |

The example reads a JSON member from the token endpoint response.
The last two checks use invented fields in memory. The starter does
not add them to the response. The worker must read a documented
extension where it handles the response, before discarding the JSON.
This example uses the JDK HTTP client in a Spring Boot application.
It does not configure Spring Security's OAuth client.

In your [integration tests](testing.md#check-the-token-response-contract),
keep that parser check separate from token validation and
[API authorization](protect-an-api.md#require-a-scope-per-route).
Never log the response or use a format field as a grant.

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

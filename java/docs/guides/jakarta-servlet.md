# Mount an OAuth2 server with Jakarta Servlet

Use a [filter](protect-an-api.md) to protect an API, or a
[backend for frontend](add-sign-in.md) to sign people in at another issuer.
When the application issues tokens, register `AuthorizationServerServlet`
with your [Jakarta Servlet](https://jakarta.ee/specifications/servlet/) container.

A prefix such as `/oauth2/*` sends `/oauth2/token` to the servlet with
`/token` as the remaining path. An exact mapping for `/oauth2/token`
leaves the entire path in `getServletPath()` and returns no path info.
The servlet expects `/token`, so that exact mapping returns 404.

## Test dispatch in embedded Tomcat

Start with Java 21, Gradle 9 and an empty `settings.gradle.kts`. This
`build.gradle.kts` includes [Tomcat](https://tomcat.apache.org/tomcat-11.0-doc/)
as the container for the local test.

```kotlin
plugins { application }
repositories { mavenCentral() }
dependencies {
    implementation(platform("com.udibo:udibo-oauth2-bom:0.11.1"))
    implementation("com.udibo:udibo-oauth2-servlet")
    implementation("com.udibo:udibo-oauth2-testing")
    implementation("org.apache.tomcat.embed:tomcat-embed-core:11.0.27")
    implementation("jakarta.annotation:jakarta.annotation-api:3.0.0")
}
application { mainClass.set("ServletIssuer") }
```

Save this as `src/main/java/ServletIssuer.java` and run `gradle run`.
The test binds a free loopback port, then tries a known endpoint with
the wrong method and an unknown path with the same method. Neither
request needs a credential.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.servlet.AuthorizationServerServlet;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.time.Duration;
import org.apache.catalina.startup.Tomcat;

public final class ServletIssuer {
  public static void main(String[] args) throws Exception {
    var server = MemoryAuthorizationServer.<Client, User>builder().build().server();
    var servlet = new AuthorizationServerServlet<>(server,
        (request, auth) -> new UserAuthentication.Reply<>(
            com.udibo.oauth2.http.HttpResponse.of(401, HttpHeaders.EMPTY, "Sign in required")),
        (client, scope, user, auth) -> new ConsentDecision.Declined());
    var base = Files.createTempDirectory("issuer-tomcat");
    var tomcat = new Tomcat();
    tomcat.setBaseDir(base.toString());
    tomcat.setPort(0);
    if (!tomcat.getConnector().setProperty("address", "127.0.0.1")) {
      throw new IllegalStateException("Could not bind loopback");
    }
    var context = tomcat.addContext("", base.toString());
    Tomcat.addServlet(context, "issuer", servlet);
    context.addServletMapping("/oauth2/*", "issuer");
    try (var client = HttpClient.newHttpClient()) {
      tomcat.start();
      String root = "http://127.0.0.1:" + tomcat.getConnector().getLocalPort() + "/oauth2/";
      var token = get(client, root + "token");
      var missing = get(client, root + "unknown");
      if (token.statusCode() != 405 || missing.statusCode() != 404
          || !token.headers().firstValue("Allow").orElseThrow().equals("POST")) {
        throw new AssertionError("Unexpected servlet dispatch");
      }
      System.out.println(token.statusCode() + " " + missing.statusCode());
    } finally {
      tomcat.stop();
      tomcat.destroy();
    }
  }

  private static HttpResponse<Void> get(HttpClient client, String url) throws Exception {
    var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).build();
    return client.send(request, HttpResponse.BodyHandlers.discarding());
  }
}
```

Look for `405 404` in the Tomcat output. The `Allow: POST` header confirms
the token endpoint received the first request. Send a form-encoded POST
when requesting a token. The 404 means the second path has no handler.

## Choose a mapping for your application

- For exact root routes, register the paths returned by
  `AuthorizationServerServlet.urlPatterns()`.
- For a dedicated prefix, register one wildcard as above. Make sure a
  reverse proxy preserves that prefix. Match each public endpoint URL in
  [server metadata](host-an-authorization-server.md).
- For [Spring Boot](spring-boot.md), let the starter register the servlet
  once and use its path setting.

The test refuses interactive login and declines consent. Supply an
authentication callback and an explicit consent policy before enabling
user sign-in. Use persistent services and HTTPS outside the test.

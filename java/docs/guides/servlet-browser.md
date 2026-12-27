# Sign in and call a protected API with Jakarta Servlet

## Try Tomcat on loopback

Use one process and in-memory sessions for this test. Start in an empty
directory. For the [local provider](../../../python/docs/guides/run-a-local-identity-provider.md),
use Python 3.11 or later in a fresh virtual environment and run
`python -m pip install udibo-oauth2`. Save this as `idp.json`.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Run `udibo-oauth2 idp dev --config idp.json`. Keep both terminals open while
you test. In a second terminal, use the same directory.

Use JDK 21 and Maven 3.9. Save this as `pom.xml`.

```xml
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId><artifactId>browser</artifactId><version>1</version>
  <properties><maven.compiler.release>21</maven.compiler.release></properties>
  <dependencies>
    <dependency><groupId>com.udibo</groupId><artifactId>udibo-oauth2-servlet</artifactId><version>0.11.0</version></dependency>
    <dependency><groupId>org.apache.tomcat.embed</groupId><artifactId>tomcat-embed-core</artifactId><version>11.0.27</version></dependency>
    <dependency><groupId>jakarta.annotation</groupId><artifactId>jakarta.annotation-api</artifactId><version>3.0.0</version></dependency>
  </dependencies>
</project>
```

Save this as `Browser.java`. Both the client and the key reader need
`allowLoopbackHttp` for the HTTP scheme and `allowPrivateNetwork` for the
address. Use these only with a fixed local provider. Set the cookie options
on **both** pending sign-ins and sessions. The temporary secret changes on
restart, so finish signing in before restarting Tomcat.

```java
import com.udibo.oauth2.*;
import com.udibo.oauth2.bff.*;
import com.udibo.oauth2.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.nio.file.Files;
import java.util.UUID;
import org.apache.catalina.startup.Tomcat;

public final class Browser extends HttpServlet {
  private static final long serialVersionUID = 1L;
  record AppClient(String id) implements Client {}
  record AppUser(String id) implements User {}

  public static void main(String[] args) throws Exception {
    String issuer = "http://127.0.0.1:9000";
    var cookies = CookieOptions.DEFAULTS.withSecure(false);
    var client = DirectClient.builder("web-app").issuer(issuer)
        .clientSecret(Secret.of("dev-secret")).allowLoopbackHttp(true).allowPrivateNetwork(true).build();
    var pending = EncryptedCookieAuthRequestStorage.builder(Secret.of(UUID.randomUUID().toString()))
        .cookie(cookies).build();
    var bff = Bff.builder(client, "http://127.0.0.1:3100/auth/callback", MemorySessionStore.create(), pending)
        .cookie(BffCookieOptions.DEFAULTS.withCookie(cookies)).scope("openid profile orders:read").build();
    var reader = JwksTokenReader.<AppClient, AppUser>builder(issuer, "https://api.example.com")
        .client(c -> new AppClient((String) c.get("client_id")))
        .user(c -> new AppUser((String) c.get("sub"))).allowLoopbackHttp(true).allowPrivateNetwork(true).build();
    var api = ResourceServer.builder(reader).build();
    var base = Files.createTempDirectory("browser").toString();
    var tomcat = new Tomcat();
    tomcat.setBaseDir(base);
    tomcat.setPort(3100);
    if (!tomcat.getConnector().setProperty("address", "127.0.0.1")) {
      throw new IllegalStateException("Could not bind loopback");
    }
    var context = tomcat.addContext("", base);
    context.addServletContainerInitializer((classes, ctx) -> {
      ctx.addServlet("auth", new BffServlet(bff)).addMapping(BffServlet.urlPatterns(bff).toArray(String[]::new));
      ctx.addFilter("session", BffProtectFilter.builder(bff, api).scope(Scope.of("orders:read")).build())
          .addMappingForUrlPatterns(null, false, "/api/*");
      ctx.addServlet("browser", new Browser()).addMapping("/");
    }, null);
    tomcat.start();
    tomcat.getServer().await();
  }

  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
    if (req.getRequestURI().equals("/api/orders")) {
      res.setContentType("text/plain");
      res.getWriter().print(BffProtectFilter.token(req).user().id());
      return;
    }
    res.setContentType("text/html");
    res.getWriter().print("""
        <form action="/auth/login" method="post"><button>Sign in</button></form>
        <button id="orders">Orders</button> <button id="logout">Sign out</button>
        <output></output>
        <script>
          const headers = {"X-CSRF": "1"};
          document.querySelector("#orders").onclick = async () => {
            const r = await fetch("/api/orders", {headers});
            document.querySelector("output").textContent = r.status + " " + await r.text();
          };
          document.querySelector("#logout").onclick = async () => {
            const r = await fetch("/auth/logout", {method: "POST", headers});
            if (r.ok) location.replace("/");
          };
        </script>
        """);
  }
}
```

```sh
mvn dependency:copy-dependencies
java -cp "target/dependency/*" Browser.java
```

Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show 200 and
`user-alice`. Choose **Sign out**, then **Orders** again and expect 401.
This ends the app session. The provider can still remember the user.
Use the demo credentials and HTTP settings only on loopback.

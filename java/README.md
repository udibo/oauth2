# Udibo OAuth2 for Java

OAuth 2.0 and OpenID Connect for Java applications: protect an API with access
tokens, sign users in to a browser app through a backend-for-frontend, or host
your own authorization server, with Jakarta Servlet adapters, a Spring Boot
starter and test helpers. It is the Java port of
[`@udibo/oauth2`](../typescript/README.md), with the same protocol behavior,
proven by the shared [conformance suite](../conformance/).

It needs Java 21 or later. For ML-DSA signing keys, use Java 24 or later
or a Java 21 build that includes ML-DSA.
The [Java OAuth2 guides](https://www.udibo.com/docs/oauth2/java) start with
installation. To try the server in memory, [check OAuth and OpenID Connect
discovery](#check-a-java-oauth2-server-in-20-lines).

Before updating, follow the [0.x upgrade steps for Java](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Install

The artifacts are on Maven Central under `com.udibo`. Import the BOM so every
module stays on one version, then add the modules you use: `udibo-oauth2`
(core), `udibo-oauth2-servlet`, `udibo-oauth2-spring-boot-starter`,
`udibo-oauth2-identity`, `udibo-oauth2-testing` and `udibo-oauth2-cli`.

With Gradle:

```kotlin
dependencies {
  implementation(platform("com.udibo:udibo-oauth2-bom:0.14.1"))
  implementation("com.udibo:udibo-oauth2-servlet")
  testImplementation("com.udibo:udibo-oauth2-testing")
}
```

With Maven:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.udibo</groupId>
      <artifactId>udibo-oauth2-bom</artifactId>
      <version>0.14.1</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>
<dependencies>
  <dependency>
    <groupId>com.udibo</groupId>
    <artifactId>udibo-oauth2-servlet</artifactId>
  </dependency>
  <dependency>
    <groupId>com.udibo</groupId>
    <artifactId>udibo-oauth2-testing</artifactId>
    <scope>test</scope>
  </dependency>
</dependencies>
```

[Quick start](docs/quickstart.md) · [Documentation index](docs/index.md) · [Examples](examples/README.md) ·
[TypeScript to Java map](EXPORTS.md) · [Java design decisions](PORTING.md)

## Protect an API

This servlet filter accepts JWT access tokens from your issuer and requires
the `profile` scope. The two projections map a token's claims to your own
client and user types; a request the filter admits carries the verified token,
which `OAuth2Filter.token(request)` returns.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import com.udibo.oauth2.servlet.OAuth2Filter;

public final class ProtectedApi {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  public static OAuth2Filter<App, Member> filter() {
    JwksTokenReader<App, Member> reader =
        JwksTokenReader.<App, Member>builder("https://auth.example.com", "https://api.example.com")
            .client(claims -> claims.get("client_id") instanceof String id ? new App(id) : null)
            .user(claims -> claims.get("sub") instanceof String sub ? new Member(sub) : null)
            .build();
    ResourceServer<App, Member> server = ResourceServer.builder(reader).build();
    return OAuth2Filter.builder(server)
        .require(RequireConditions.builder().scope(Scope.of("profile")).build())
        .build();
  }

  private ProtectedApi() {}
}
```

With Spring Boot, the starter builds the same reader from
`udibo.oauth2.resource-server.issuer` and `audience`. Follow the
[Spring Boot configuration](https://www.udibo.com/docs/oauth2/java/guides/protect-an-api#with-spring-boot)
or [register the Jakarta Servlet filter](https://www.udibo.com/docs/oauth2/java/guides/protect-an-api#without-spring).
The [API guide](docs/guides/protect-an-api.md) and
[`api-service` example](examples/README.md#api-service) follow the code in this checkout.

## Sign users in

When another issuer signs people in, the application acts as a client.
Use the [backend for frontend](docs/guides/add-sign-in.md) to keep tokens
on the server. If Udibo is your issuer, [register a server web app](https://www.udibo.com/docs/identity/get-started#1-register-the-application)
with the exact callback URL your backend handles.

If your app issues tokens itself, start with the check below.

## Check a Java OAuth2 server in 20 lines

The OAuth2 and OpenID Connect discovery documents have different
requirements. This example shows what a Java client can discover when
the server has no OpenID Connect signing keys.

In a Java 21 Gradle or Maven project with the dependencies above, save
`IssuerCheck.java` under `src/test/java`.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import java.net.URI;

public final class IssuerCheck {
  public static void main(String[] args) throws Exception {
    String issuer = "https://issuer.example";
    var fixture = MemoryAuthorizationServer.<Client, User>builder().issuer(issuer).build();
    var server = fixture.server();
    String base = issuer + "/.well-known/";
    var oauth = server.handleMetadataRequest(
        HttpRequest.get(URI.create(base + "oauth-authorization-server")));
    var oidc = server.handleOidcMetadataRequest(
        HttpRequest.get(URI.create(base + "openid-configuration")));
    if (oauth.status() != 200 || oidc.status() != 404) throw new AssertionError();
    System.out.println(oauth.status() + " " + oidc.status());
  }
}
```

Run the class from your IDE using the test classpath. For Gradle with
the Java plugin, you can also add this task to `build.gradle.kts` and
run `gradle checkIssuer`.

```kotlin
tasks.register<JavaExec>("checkIssuer") {
  classpath = sourceSets["test"].runtimeClasspath
  mainClass.set("IssuerCheck")
}
```

Expect `200 404`. The in-memory server handles both requests without
opening a port. To run a Java OpenID Connect provider,
[configure signing keys](https://www.udibo.com/docs/oauth2/java/guides/host-an-authorization-server#turn-on-openid-connect)
and check OIDC discovery again.

For HTTP routes, [check Spring Boot registration](docs/guides/spring-boot.md)
or [mount a Jakarta servlet](docs/guides/jakarta-servlet.md).
Replace the memory services with persistent stores before deployment.
If you are still deciding who should operate the issuer,
[compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Compile individual guide examples

Use a separate Java 21 project for each example unless the guide tells you
to combine files. For snippets without a build file, save the following as
`build.gradle.kts`. It supplies the identity, servlet, Spring and testing
libraries used across the guides. Save the example in `src/test/java` under
the class name with a `.java` extension and run `gradle testClasses`.
Keep any application credentials outside your source files.

```kotlin
plugins { java }
repositories { mavenCentral() }
dependencies {
    testImplementation(platform("org.springframework.boot:spring-boot-dependencies:4.2.0"))
    testImplementation(platform("com.udibo:udibo-oauth2-bom:0.14.1"))
    testImplementation("com.udibo:udibo-oauth2-identity")
    testImplementation("com.udibo:udibo-oauth2-spring-boot-starter")
    testImplementation("com.udibo:udibo-oauth2-testing")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc")
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.jspecify:jspecify:1.0.0")
}
```

## Artifacts

All artifacts use the group id `com.udibo`. Each is a named Java module; the
Spring Boot starter is an automatic module, since Spring runs on the class path.

| Artifact                            | Module                       | Holds                                                                                          |
| ----------------------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------- |
| `udibo-oauth2`                      | `com.udibo.oauth2`           | Resource server, authorization server, direct client and backend-for-frontend, crypto and JOSE |
| `udibo-oauth2-identity`             | `com.udibo.oauth2.identity`  | Sign-in for apps that host it: passwords, MFA, passkeys, sign-in links, external providers and account migration |
| `udibo-oauth2-servlet`              | `com.udibo.oauth2.servlet`   | Jakarta Servlet filters and servlets for each role                                             |
| `udibo-oauth2-spring-boot-starter`  | `com.udibo.oauth2.spring`    | Spring Boot 4 auto-configuration and Spring Security integration                               |
| `udibo-oauth2-testing`              | `com.udibo.oauth2.testing`   | In-memory stores, a fake tenant, a manual clock and store contract suites (JUnit test interfaces) |
| `udibo-oauth2-cli`                  | `com.udibo.oauth2.cli`       | The `udibo-oauth2` command: signing keys and a local identity provider                         |
| `udibo-oauth2-bom`                  |                              | Bill of materials: one version for every artifact above                                        |

Import the BOM and leave the versions off the rest:

```kotlin
dependencies {
    implementation(platform("com.udibo:udibo-oauth2-bom:<version>"))
    implementation("com.udibo:udibo-oauth2-servlet")
}
```

Before changing the BOM, [check the release notes and license](docs/stability.md#check-a-java-release)
and run your tests with the version you plan to deploy.

Every Java code block in this README, in [`docs/`](docs/index.md) and in the
shared [operator guides](../docs/README.md) compiles in CI
(`./gradlew :docs:test`), so they stay in step with the code.

Contributors: start with [`AGENTS.md`](AGENTS.md).

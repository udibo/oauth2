# Udibo OAuth2 for Java

OAuth 2.0 and OpenID Connect for Java applications: protect an API with access
tokens, sign users in to a browser app through a backend-for-frontend, or host
your own authorization server, with Jakarta Servlet adapters, a Spring Boot
starter and test helpers. It is the Java port of
[`@udibo/oauth2`](../typescript/README.md), with the same protocol behavior,
proven by the shared [conformance suite](../conformance/).

It needs Java 21 or later; ML-DSA signing keys need Java 24 or later.

## Install

The artifacts are on Maven Central under `com.udibo`. Import the BOM so every
module stays on one version, then add the modules you use: `udibo-oauth2`
(core), `udibo-oauth2-servlet`, `udibo-oauth2-spring-boot-starter`,
`udibo-oauth2-identity`, `udibo-oauth2-testing` and `udibo-oauth2-cli`.

With Gradle:

```kotlin
dependencies {
  implementation(platform("com.udibo:udibo-oauth2-bom:0.2.0"))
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
      <version>0.2.0</version>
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
`udibo.oauth2.resource-server.issuer` and `audience`; see the
[guide](docs/guides/protect-an-api.md) and the
[`api-service` example](examples/README.md#api-service).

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

Every Java code block in this README, in [`docs/`](docs/index.md) and in the
shared [operator guides](../docs/README.md) compiles in CI
(`./gradlew :docs:test`), so they stay in step with the code.

Contributors: start with [`AGENTS.md`](AGENTS.md).

# Test your integration

`udibo-oauth2-testing` holds what your tests need: in-memory stores, a real
authorization server reachable in-process, a clock you move by hand, BFF
session fixtures, a stand-in Udibo tenant, and the contract suites your own
stores must pass, as JUnit 5 test interfaces. Add
`com.udibo:udibo-oauth2-testing` as a test dependency.

| Type                         | What it is                                                                   |
| ---------------------------- | ---------------------------------------------------------------------------- |
| `Memory*` stores             | In-memory clients, users, tokens, codes, device codes and identity stores    |
| `MemoryAuthorizationServer`  | A real `AuthorizationServer` over those stores, with an in-process transport |
| `ManualClock`                | A `java.time.Clock` you move by hand                                         |
| `BffTesting`                 | Seeds, expires and reads BFF sessions                                        |
| `FakeTenant`                 | A stand-in for a Udibo Identity tenant                                       |
| `contract.*Contract`         | The shared contract suites, one JUnit interface per store                    |

## Test protected routes without an issuer

Build your resource server over a `TokenReader` that answers from a map, and
call it in-process. Your scope checks and error answers run as in production;
only the token lookup is replaced.

```java
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ProtectedRouteTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final Map<String, Token<App, Person>> tokens =
      Map.of(
          "reader",
          Token.<App, Person>builder(Secret.of("reader"), new App("web"))
              .user(new Person("alice"))
              .scope(Scope.of("read"))
              .build());

  private final ResourceServer<App, Person> server =
      ResourceServer.<App, Person>builder(tokens::get).build();

  private static HttpRequest call(String token) {
    return HttpRequest.builder("GET", URI.create("https://api.test/items"))
        .header("Authorization", "Bearer " + token)
        .build();
  }

  @Test
  void aReaderReadsItems() throws Exception {
    Token<App, Person> token = server.authenticate(call("reader"), Scope.of("read"));
    assertEquals("alice", token.user().id());
  }

  @Test
  void aReaderCannotWrite() throws Exception {
    OAuth2Exception refused =
        assertThrows(
            OAuth2Exception.class, () -> server.authenticate(call("reader"), Scope.of("write")));
    assertEquals(403, refused.status());
  }
}
```

In a Spring Boot test, declare the same `TokenReader` as a bean; the starter
builds the `ResourceServer` over it, and `MockMvc` calls your controllers
through the real security chain.

## Run client code against a real server

`MemoryAuthorizationServer` is a full `AuthorizationServer` over in-memory
stores. Its `transport()` hands requests to the server in-process, so a
`DirectClient` built with it talks to a real server with no sockets.

```java
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import java.util.Set;
import org.junit.jupiter.api.Test;

class MachineClientTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  @Test
  void getsAToken() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth =
        MemoryAuthorizationServer.<App, Person>builder()
            .issuer("https://as.test")
            .client(
                new App("worker", Set.of(GrantType.Standard.CLIENT_CREDENTIALS)),
                Secret.of("worker-secret"),
                null)
            .build();
    DirectClient client =
        DirectClient.builder("worker")
            .issuer("https://as.test")
            .clientSecret(Secret.of("worker-secret"))
            .transport(oauth.transport())
            .build();

    ClientToken token = client.clientCredentialsToken(Scope.of("jobs"));

    assertEquals("Bearer", token.tokenType());
  }
}
```

`authorize(url)` drives the authorization endpoint for a signed-in user, so a
test can run the whole code flow: take the `code` from the redirect and
exchange it with `DirectClient.exchangeAuthorizationCode`.

## Check the token response contract

For a service that reads reports, test these three decisions separately.

1. **Grant.** The issuer grants a read scope and refuses a write scope.
   Run the [client credentials check](host-an-authorization-server.md#test-client-credentials-in-java).
2. **Parsing.** A successful response has the required token fields.
   For a provider extension, try a missing field, a valid value and an
   unexpected type. The [Spring Boot example](spring-boot.md#check-a-custom-token-response-field)
   uses synthetic fields so the fixtures contain no credentials.
3. **Authorization.** The worker can read the report and cannot change
   it. Assert that the refused request leaves the record unchanged.
   Check the scope [on the API route](protect-an-api.md#require-a-scope-per-route).

A failure at step two calls for checking the documented response format.
Granting the worker more permissions cannot repair a parsing error.

## Control time

Pass a `ManualClock` everywhere a builder takes a `clock`, then call
`advance` to expire codes, tokens and sessions without sleeping:
`ManualClock.at(Instant.parse("2030-01-01T00:00:00Z"))`, then
`clock.advance(Duration.ofHours(2))`.

## Seed a BFF session

`BffTesting.createTestSession(bff)` stores a signed-in session in the BFF's
own store and answers the `Cookie` header value for it, so a test can call
protected routes without running sign-in. `TestSession` chooses the tokens,
user and times; `forceTokenExpiry` makes the next request refresh, and
`readTestSession` shows what the BFF stored.

## Check your own stores

[Look up the storage interface](../extension-points.md) your grant uses.
For example, `RefreshTokenStore.rotate` must claim the current token and
save its successor in one atomic step.

Every store interface has a contract suite: a JUnit interface whose default
`@Test` methods are the shared cases from `conformance/contracts/`. Implement
it in a test class that builds a fresh store per test, and the cases run in
your build. A store over a real database runs them against that database.

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.contract.TokenStoreContract;
import java.time.Clock;

class MyTokenStoreTest
    implements TokenStoreContract<
        MyTokenStoreTest.App, MyTokenStoreTest.Person, MemoryTokenStore<
            MyTokenStoreTest.App, MyTokenStoreTest.Person>> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  @Override
  public MemoryTokenStore<App, Person> newStore() {
    // Return your own store here, over a fresh schema or key prefix.
    return MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), Clock.systemUTC());
  }

  @Override
  public App client(int seq) {
    return new App("client-" + seq);
  }

  @Override
  public Person user(int seq) {
    return new Person("user-" + seq);
  }
}
```

The suites cover the races and edge cases a store must get right, such as a
code redeemed twice at once or a refresh token rotated by two requests.
Optional capabilities are `default boolean supports...()` methods; a case
whose capability your store lacks is skipped through an assumption.

## Test an app that signs in with Udibo

`FakeTenant` stands in for a Udibo Identity tenant: it seeds people,
organizations, roles and machine clients, and serves the tenant's endpoints
in-process through `transport()`, as `MemoryAuthorizationServer` does. `TenantContract` is the suite a tenant must pass; the library
runs it against `FakeTenant`, so your tests can rely on the same behavior.

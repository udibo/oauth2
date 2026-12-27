package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code authorization-code-service} contract suite ({@code
 * conformance/contracts/authorization-code-service.yaml}). Implement it in a test class whose
 * {@link #newService()} returns a fresh, empty service and whose {@link #client()} and {@link
 * #user()} build the records the codes are issued for.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface AuthorizationCodeServiceContract<TClient extends Client, TUser extends User> {
  /** Concurrent callers in the race case. */
  int CONCURRENT_CALLERS = 16;

  /**
   * A fresh, empty service for one test.
   *
   * @return the service under test
   * @throws Exception when it cannot be built
   */
  AuthorizationCodeService<TClient, TUser> newService() throws Exception;

  /**
   * The client codes are issued to.
   *
   * @return the client
   */
  TClient client();

  /**
   * The user codes are issued for.
   *
   * @return the user
   */
  TUser user();

  /**
   * The clock the service reads. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * A resource the store supports, for the resource case, or {@code null} to skip it.
   *
   * @return the resource, or {@code null}
   */
  default @Nullable String supportedResource() {
    return null;
  }

  /**
   * Whether the store keeps an actor, for the actor case.
   *
   * @return whether the actor case runs; {@code false} by default
   */
  default boolean supportsActor() {
    return false;
  }

  /**
   * Whether the store supports codes bound to a DPoP key.
   *
   * @return whether the thumbprint case runs
   */
  default boolean supportsDpopJkt() {
    return false;
  }

  /**
   * Preserves the thumbprint through save and get.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Preserves the DPoP key [contract:authorization-code-service/preserves-dpop-jkt-through-save]")
  default void preservesDpopJkt() throws Exception {
    assumeTrue(supportsDpopJkt(), "the store declares no DPoP key support");
    String jkt = "A".repeat(43);
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> saved = service.save(code(service).dpopJkt(jkt).build());
    assertEquals(jkt, saved.dpopJkt());
    AuthorizationCode<TClient, TUser> fetched = service.get(saved.code().expose());
    assertNotNull(fetched);
    assertEquals(jkt, fetched.dpopJkt());
  }

  private AuthorizationCode.Builder<TClient, TUser> code(
      AuthorizationCodeService<TClient, TUser> service) throws Exception {
    return AuthorizationCode.builder(
        Secret.of(service.generateCode(client(), user(), null)),
        service.expiresAt(client(), user(), null),
        client(),
        user());
  }

  /**
   * generateCode returns unique strings.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "generateCode returns unique strings"
          + " [contract:authorization-code-service/generatecode-returns-unique-strings]")
  default void generateCodeReturnsUniqueStrings() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    assertNotEquals(
        service.generateCode(client(), user(), null), service.generateCode(client(), user(), null));
  }

  /**
   * expiresAt returns a future time.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "expiresAt returns a future date"
          + " [contract:authorization-code-service/expiresat-returns-future-date]")
  default void expiresAtReturnsAFutureTime() throws Exception {
    assertTrue(newService().expiresAt(client(), user(), null).isAfter(clock().instant()));
  }

  /**
   * save and get round-trip an authorization code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + get round-trips an authorization code"
          + " [contract:authorization-code-service/save-get-round-trips-authorization]")
  default void saveAndGetRoundTrip() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> code =
        code(service)
            .redirectUri("http://app/cb")
            .challenge("abc")
            .challengeMethod("S256")
            .nonce("nonce-1")
            .build();
    service.save(code);
    AuthorizationCode<TClient, TUser> fetched = service.get(code.code().expose());
    assertNotNull(fetched);
    assertEquals(code.code().expose(), fetched.code().expose());
    assertEquals(client().id(), fetched.client().id());
    assertEquals("http://app/cb", fetched.redirectUri());
    assertEquals("abc", fetched.challenge());
    assertEquals("nonce-1", fetched.nonce());
  }

  /**
   * Preserves the exact resource through save and get.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Preserves the exact resource through save and get"
          + " [contract:authorization-code-service/preserves-exact-resource-through-save]")
  default void preservesTheExactResource() throws Exception {
    String resource = supportedResource();
    assumeTrue(resource != null, "the store declares no supported resource");
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> saved =
        service.save(code(service).resource(resource).build());
    assertEquals(resource, saved.resource());
    AuthorizationCode<TClient, TUser> fetched = service.get(saved.code().expose());
    assertNotNull(fetched);
    assertEquals(
        resource,
        fetched.resource(),
        "a store must retain the accepted resource, not just return its input from save");
  }

  /**
   * Preserves the RFC 8693 actor through save and get.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Preserves the RFC 8693 actor through save and get"
          + " [contract:authorization-code-service/preserves-actor-through-save]")
  default void preservesTheActor() throws Exception {
    assumeTrue(supportsActor(), "the store declares no actor support");
    ActorClaim actor =
        new ActorClaim(
            "support-7", "support-console", new ActorClaim("agent", "agent-client", null));
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> saved = service.save(code(service).actor(actor).build());
    assertEquals(actor, saved.actor());
    AuthorizationCode<TClient, TUser> fetched = service.get(saved.code().expose());
    assertNotNull(fetched);
    assertEquals(
        actor,
        fetched.actor(),
        "a store must retain the actor, not just return its input from save");
  }

  /**
   * get returns nothing for an unknown code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Get returns undefined for an unknown code"
          + " [contract:authorization-code-service/get-returns-undefined-unknown-code]")
  default void getReturnsNothingForAnUnknownCode() throws Exception {
    assertNull(newService().get("missing"));
  }

  /**
   * get finds nothing for the placeholder a secret prints, with a code saved.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Get finds nothing for the placeholder a secret prints, with a code saved"
          + " [contract:authorization-code-service/get-finds-nothing-by-placeholder-code]")
  default void getFindsNothingByThePlaceholder() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    service.save(code(service).build());
    assertNull(
        service.get(Secret.PLACEHOLDER),
        "a store that keyed codes by the Secret's toString() keys every code by the placeholder");
  }

  /**
   * revoke deletes the code by string.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revoke deletes the code by string"
          + " [contract:authorization-code-service/revoke-deletes-code-string]")
  default void revokeDeletesTheCode() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> code = service.save(code(service).build());
    assertTrue(service.revoke(code.code().expose()));
    assertNull(service.get(code.code().expose()));
  }

  /**
   * revoke returns false for an unknown code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revoke returns false for an unknown code"
          + " [contract:authorization-code-service/revoke-returns-false-unknown-code]")
  default void revokeReturnsFalseForAnUnknownCode() throws Exception {
    assertFalse(newService().revoke("missing"));
  }

  /**
   * revoke answers false for a code it already revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revoke answers false for a code it already revoked"
          + " [contract:authorization-code-service/revoke-answers-false-code-already]")
  default void revokeAnswersFalseTheSecondTime() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> code = service.save(code(service).build());
    AuthorizationCode<TClient, TUser> saved = service.get(code.code().expose());
    assertNotNull(saved);
    assertTrue(service.revoke(saved.code().expose()));
    assertFalse(
        service.revoke(saved.code().expose()),
        "a token request claims the code by revoking it; a second true lets a replay mint another"
            + " token");
  }

  /**
   * revoke claims a saved code for exactly one of several concurrent callers.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revoke claims a saved code for exactly one of several concurrent callers"
          + " [contract:authorization-code-service/revoke-claims-saved-code-exactly]")
  default void revokeClaimsACodeForExactlyOneCaller() throws Exception {
    AuthorizationCodeService<TClient, TUser> service = newService();
    AuthorizationCode<TClient, TUser> code = service.save(code(service).build());
    String value = code.code().expose();
    List<Boolean> claims = AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> service.revoke(value));
    assertEquals(
        1,
        claims.stream().filter(Boolean::booleanValue).count(),
        "a revoke that reads then deletes answers true to every caller and each mints a token");
    assertNull(service.get(value));
  }
}

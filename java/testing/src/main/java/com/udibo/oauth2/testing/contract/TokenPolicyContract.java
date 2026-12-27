package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Instant;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-policy} contract suite ({@code conformance/contracts/token-policy.yaml}).
 * Implement it in a test class whose {@link #newPolicy()} returns the policy under test.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenPolicyContract<TClient extends Client, TUser extends User> {
  /**
   * The policy under test, fresh for each test.
   *
   * @return the policy
   * @throws Exception when it cannot be built
   */
  TokenPolicy<TClient, TUser> newPolicy() throws Exception;

  /**
   * The fixture client.
   *
   * @return the client
   */
  TClient client();

  /**
   * The fixture user.
   *
   * @return the user
   */
  TUser user();

  /**
   * A scope the policy grants the fixture client. Override it when {@code acceptedScope} refuses
   * scopes outside a fixed vocabulary. {@code read} by default.
   *
   * @return the scope value
   */
  default String supportedScope() {
    return "read";
  }

  /**
   * The clock the policy reads. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * Grants a supported scope to a client and user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "grants a supported scope to a client and user"
          + " [contract:token-policy/grants-supported-scope-client-user]")
  default void grantsASupportedScope() throws Exception {
    ScopeDecision decision =
        newPolicy().acceptedScope(client(), user(), Scope.parse(supportedScope()));
    switch (decision) {
      case ScopeDecision.Accept a -> {}
      case ScopeDecision.Grant g -> assertEquals(supportedScope(), g.scope().toString());
      case ScopeDecision.Reject r -> throw new AssertionError("a supported scope was rejected");
    }
  }

  /**
   * Does not refuse a supported scope for a client with no user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "does not refuse a supported scope for a client with no user"
          + " [contract:token-policy/accepts-scope-client-no-user]")
  default void acceptsAScopeWithNoUser() throws Exception {
    ScopeDecision decision =
        newPolicy().acceptedScope(client(), null, Scope.parse(supportedScope()));
    assertFalse(
        decision instanceof ScopeDecision.Reject, "scope must not be rejected for lack of a user");
  }

  /**
   * Dates an access token's expiry after now with a user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "dates an access token's expiry after now with a user"
          + " [contract:token-policy/dates-access-expiry-after-now]")
  default void datesAccessExpiryWithAUser() throws Exception {
    assertAccessExpiry(user());
  }

  /**
   * Dates an access token's expiry after now without a user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "dates an access token's expiry after now without a user"
          + " [contract:token-policy/dates-access-expiry-after-now]")
  default void datesAccessExpiryWithoutAUser() throws Exception {
    assertAccessExpiry(null);
  }

  private void assertAccessExpiry(@Nullable TUser user) throws Exception {
    TokenPolicy<TClient, TUser> policy = newPolicy();
    Instant before = clock().instant();
    Instant expiresAt = policy.accessTokenExpiresAt(client(), user, Scope.parse(supportedScope()));
    if (expiresAt != null) {
      assertTrue(expiresAt.isAfter(before), "the access token expires after now");
    }
  }

  /**
   * Dates a refresh token's expiry after now.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "dates a refresh token's expiry after now"
          + " [contract:token-policy/dates-refresh-expiry-after-now]")
  default void datesRefreshExpiry() throws Exception {
    TokenPolicy<TClient, TUser> policy = newPolicy();
    Instant before = clock().instant();
    Instant expiresAt =
        policy.refreshTokenExpiresAt(client(), user(), Scope.parse(supportedScope()));
    if (expiresAt != null) {
      assertTrue(expiresAt.isAfter(before), "the refresh token expires after now");
    }
  }

  /**
   * Ends a family no earlier than its anchor.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "ends a family no earlier than its anchor [contract:token-policy/ends-family-after-anchor]")
  default void endsAFamilyAfterItsAnchor() throws Exception {
    TokenPolicy<TClient, TUser> policy = newPolicy();
    Instant anchor = clock().instant();
    Instant expiresAt =
        policy.refreshTokenFamilyExpiresAt(client(), user(), anchor, Scope.parse(supportedScope()));
    if (expiresAt != null) {
      assertTrue(expiresAt.isAfter(anchor), "the family ends after its anchor");
    }
  }
}

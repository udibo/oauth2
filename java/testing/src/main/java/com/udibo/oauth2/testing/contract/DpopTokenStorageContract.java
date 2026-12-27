package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code dpop-token-storage} contract suite ({@code
 * conformance/contracts/dpop-token-storage.yaml}): a token store keeps a bound token's {@code
 * confirmation} through every read, since a store that drops it turns a sender-constrained token
 * into a bearer token. Implement it in a test class whose {@link #newStore()} returns a fresh store
 * that accepts {@link #client()} and {@link #user()}.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface DpopTokenStorageContract<TClient extends Client, TUser extends User> {
  /**
   * A fresh store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  TokenStore<TClient, TUser> newStore() throws Exception;

  /**
   * The client the suite's tokens are issued to.
   *
   * @return the client
   */
  TClient client();

  /**
   * The user the suite's tokens are issued for.
   *
   * @return the user
   */
  TUser user();

  /**
   * The clock the store reads; the suite builds its expiry times from it. The system clock by
   * default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private RefreshToken<TClient, TUser> save(TokenStore<TClient, TUser> store, @Nullable String jkt)
      throws Exception {
    Instant later = clock().instant().plus(Duration.ofHours(1));
    Token<TClient, TUser> token =
        Token.<TClient, TUser>builder(Secret.of(UUID.randomUUID().toString()), client())
            .accessTokenExpiresAt(later)
            .user(user())
            .confirmation(jkt == null ? null : new TokenConfirmation(jkt))
            .build();
    RefreshToken<TClient, TUser> refresh =
        RefreshToken.of(token, Secret.of(UUID.randomUUID().toString()))
            .withRefreshTokenExpiresAt(later);
    store.saveRefreshToken(refresh);
    return refresh;
  }

  /**
   * Keeps a bound token's confirmation through every read.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps a bound token's confirmation through every read"
          + " [contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]")
  default void keepsBoundTokensConfirmationThrough() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    String jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
    RefreshToken<TClient, TUser> saved = save(store, jkt);
    Token<TClient, TUser> access = store.getToken(saved.token().accessToken().expose());
    assertNotNull(access, "the access token reads back");
    assertEquals(new TokenConfirmation(jkt), access.confirmation());
    RefreshToken<TClient, TUser> refresh = store.getRefreshToken(saved.refreshToken().expose());
    assertNotNull(refresh, "the refresh token reads back");
    assertEquals(new TokenConfirmation(jkt), refresh.token().confirmation());
  }

  /**
   * Reads a token saved without a confirmation back without one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Reads a token saved without a confirmation back without one"
          + " [contract:dpop-token-storage/reads-token-saved-without-confirmation]")
  default void readsTokenSavedWithoutConfirmation() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    RefreshToken<TClient, TUser> saved = save(store, null);
    Token<TClient, TUser> access = store.getToken(saved.token().accessToken().expose());
    assertNotNull(access, "the access token reads back");
    assertNull(access.confirmation());
  }
}

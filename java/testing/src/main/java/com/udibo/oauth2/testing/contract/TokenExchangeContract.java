package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-exchange} contract suite ({@code conformance/contracts/token-exchange.yaml}):
 * the storage a token store must provide before it backs the token exchange grant (RFC 8693). The
 * issued token's actor chain and {@code exchangedFrom} link survive the save and read round trip,
 * and revoking a subject token ends every token exchanged from it, recursively.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenExchangeContract<TClient extends Client, TUser extends User> {
  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  TokenStore<TClient, TUser> newStore() throws Exception;

  /**
   * A client with the given id: {@code exchange-subject-client} or {@code exchange-agent-client}.
   *
   * @param id the client id
   * @return the client
   */
  TClient client(String id);

  /**
   * The user the tokens are issued for.
   *
   * @return the user
   */
  TUser user();

  /**
   * The clock the suite builds fixture times from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private String save(
      TokenStore<TClient, TUser> store,
      TClient client,
      @Nullable ActorClaim actor,
      @Nullable String exchangedFrom)
      throws Exception {
    String accessToken = UUID.randomUUID().toString();
    store.save(
        Token.<TClient, TUser>builder(Secret.of(accessToken), client)
            .user(user())
            .accessTokenExpiresAt(clock().instant().plusSeconds(3600))
            .actor(actor)
            .exchangedFrom(exchangedFrom)
            .build());
    return accessToken;
  }

  private String exchangeFrom(TokenStore<TClient, TUser> store, String subject, ActorClaim actor)
      throws Exception {
    return save(store, client("exchange-agent-client"), actor, Crypto.sha256Hex(subject));
  }

  private ActorClaim agent() {
    String id = client("exchange-agent-client").id();
    return new ActorClaim(id, id, null);
  }

  /**
   * Round-trips a nested actor chain and the exchange link.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "round-trips a nested actor chain and the exchange link"
          + " [contract:token-exchange/round-trips-nested-actor-chain]")
  default void roundTripsTheActorChainAndLink() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    String subject = save(store, client("exchange-subject-client"), null, null);
    String agent = client("exchange-agent-client").id();
    ActorClaim actor =
        new ActorClaim(agent, agent, new ActorClaim("earlier", "earlier-client", null));
    String exchanged = exchangeFrom(store, subject, actor);
    Token<TClient, TUser> read = store.getToken(exchanged);
    assertNotNull(read);
    assertEquals(actor, read.actor());
    assertEquals(Crypto.sha256Hex(subject), read.exchangedFrom());
  }

  /**
   * Leaves a token saved without an actor without one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "leaves a token saved without an actor without one"
          + " [contract:token-exchange/leaves-token-saved-without-actor]")
  default void leavesAPlainTokenPlain() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    String subject = save(store, client("exchange-subject-client"), null, null);
    Token<TClient, TUser> read = store.getToken(subject);
    assertNotNull(read);
    assertNull(read.actor());
    assertNull(read.exchangedFrom());
  }

  /**
   * Ends exchanged tokens, recursively, when the subject is revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "ends exchanged tokens, recursively, when the subject is revoked"
          + " [contract:token-exchange/ends-exchanged-tokens-recursively-subject]")
  default void endsExchangedTokensRecursively() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    String subject = save(store, client("exchange-subject-client"), null, null);
    String child = exchangeFrom(store, subject, agent());
    String grandchild = exchangeFrom(store, child, agent());
    String greatGrandchild = exchangeFrom(store, grandchild, agent());
    store.revoke(subject, TokenTypeHint.ACCESS_TOKEN);
    assertNull(store.getToken(child));
    assertNull(store.getToken(grandchild));
    assertNull(store.getToken(greatGrandchild));
  }

  /**
   * Keeps the subject when an exchanged token is revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "keeps the subject when an exchanged token is revoked"
          + " [contract:token-exchange/keeps-subject-exchanged-token-revoked]")
  default void keepsTheSubject() throws Exception {
    TokenStore<TClient, TUser> store = newStore();
    String subject = save(store, client("exchange-subject-client"), null, null);
    String child = exchangeFrom(store, subject, agent());
    store.revoke(child, TokenTypeHint.ACCESS_TOKEN);
    assertNull(store.getToken(child));
    Token<TClient, TUser> read = store.getToken(subject);
    assertNotNull(read);
    assertEquals(subject, read.accessToken().expose());
  }
}

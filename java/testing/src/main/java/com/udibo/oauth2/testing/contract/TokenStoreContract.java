package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-store} contract suite ({@code conformance/contracts/token-store.yaml}): the code
 * grant's replay revocation and the refresh grant's rotation. Implement it in a test class whose
 * {@link #newStore()} returns a fresh, empty store and whose {@link #client(int)} and {@link
 * #user(int)} build distinct records. The code exchange has a suite of its own.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TStore> the store type, both an authorization code and a refresh token store
 */
public interface TokenStoreContract<
    TClient extends Client,
    TUser extends User,
    TStore extends
        AuthorizationCodeTokenStore<TClient, TUser> & RefreshTokenStore<TClient, TUser>> {
  /** Concurrent callers in the race case. */
  int CONCURRENT_CALLERS = 16;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  TStore newStore() throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  TClient client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  TUser user(int seq);

  /**
   * The clock the store reads; the suite builds its fixture times from it. The system clock by
   * default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * Lets time pass on the store's clock. Sleeps by default.
   *
   * @param amount how long
   * @throws Exception when interrupted
   */
  default void advance(Duration amount) throws Exception {
    Thread.sleep(amount);
  }

  /**
   * A new rotation-family id the store accepts, distinct on every call. A random UUID by default.
   *
   * @return the family id
   */
  default String familyId() {
    return UUID.randomUUID().toString();
  }

  /**
   * A scope the store accepts. {@code read} by default.
   *
   * @return the scope
   */
  default String supportedScope() {
    return "read";
  }

  /**
   * A resource the store keeps on access tokens, or {@code null} to skip that case.
   *
   * @return the resource, or {@code null}
   */
  default @Nullable String supportedResource() {
    return null;
  }

  /**
   * A resource the store keeps on refresh tokens and their rotations, or {@code null} to skip those
   * cases.
   *
   * @return the resource, or {@code null}
   */
  default @Nullable String supportedRefreshResource() {
    return null;
  }

  /**
   * Whether {@code revokeCode} checks the presenting client. When {@code false}, the suite reports
   * what is not covered instead of passing in silence.
   *
   * @return {@code true} by default
   */
  default boolean revokeCodeChecksClient() {
    return true;
  }

  /**
   * Whether {@code revokeCode} checks the presented verifier hash. When {@code false}, the suite
   * reports what is not covered instead of passing in silence.
   *
   * @return {@code true} by default
   */
  default boolean revokeCodeChecksVerifier() {
    return true;
  }

  private static String uuid() {
    return UUID.randomUUID().toString();
  }

  private static String verifierHash() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return HexFormat.of().formatHex(bytes);
  }

  private Token<TClient, TUser> access(String value) {
    return Token.<TClient, TUser>builder(Secret.of(value), client(1)).user(user(1)).build();
  }

  private RefreshToken<TClient, TUser> member(
      String familyId, @Nullable Instant refreshTokenExpiresAt) {
    Instant now = clock().instant();
    return RefreshToken.of(
            Token.<TClient, TUser>builder(Secret.of(uuid()), client(1))
                .user(user(1))
                .accessTokenExpiresAt(now.plusSeconds(60))
                .build(),
            Secret.of(uuid()))
        .withRefreshTokenExpiresAt(
            refreshTokenExpiresAt == null ? now.plusSeconds(600) : refreshTokenExpiresAt)
        .withFamily(familyId, now.minusSeconds(60));
  }

  private RefreshToken<TClient, TUser> boundMember(String familyId, String resource) {
    RefreshToken<TClient, TUser> token = member(familyId, null);
    return token.withToken(
        token.token().toBuilder().scope(Scope.parse(supportedScope())).resource(resource).build());
  }

  private RefreshToken<TClient, TUser> withCode(
      RefreshToken<TClient, TUser> token, String code, @Nullable String codeVerifierHash) {
    return token.withToken(
        token.token().toBuilder().code(Secret.of(code)).codeVerifierHash(codeVerifierHash).build());
  }

  private RefreshToken<TClient, TUser> saveMember(
      TStore store, String familyId, @Nullable Instant refreshTokenExpiresAt) throws Exception {
    RefreshToken<TClient, TUser> token = member(familyId, refreshTokenExpiresAt);
    store.saveRefreshToken(token);
    return token;
  }

  private boolean isLive(TStore store, RefreshToken<TClient, TUser> token) throws Exception {
    return store.getRefreshToken(token.refreshToken().expose()) != null
        || store.getToken(token.token().accessToken().expose()) != null;
  }

  private String issueFromCode(TStore store, String code, @Nullable String codeVerifierHash)
      throws Exception {
    String value = uuid();
    store.save(
        Token.<TClient, TUser>builder(Secret.of(value), client(1))
            .user(user(1))
            .code(Secret.of(code))
            .codeVerifierHash(codeVerifierHash)
            .build());
    return value;
  }

  private RefreshToken<TClient, TUser> rotateOut(
      TStore store, String familyId, RefreshToken<TClient, TUser> successor) throws Exception {
    RefreshToken<TClient, TUser> parent = saveMember(store, familyId, null);
    assertNotNull(store.rotate(parent, successor));
    RefreshToken<TClient, TUser> tombstone =
        store.getRevokedRefreshToken(parent.refreshToken().expose());
    assertNotNull(
        tombstone,
        "a store that judges the replay grace must still return every rotated-out tombstone");
    assertEquals(familyId, tombstone.familyId());
    assertNotNull(tombstone.rotatedAt());
    return tombstone;
  }

  /**
   * Preserves the exact resource through save and lookup with or without a user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Preserves the exact resource through save and lookup with or without a user [contract:token-store/preserves-exact-resource-through-save]")
  default void preservesTheExactResourceThroughSave() throws Exception {
    String resource = supportedResource();
    assumeTrue(resource != null, "the store declares no supported resource");
    TStore store = newStore();
    for (boolean withUser : new boolean[] {false, true}) {
      Token.Builder<TClient, TUser> builder =
          Token.<TClient, TUser>builder(Secret.of(uuid()), client(1))
              .scope(Scope.parse(supportedScope()))
              .resource(resource);
      if (withUser) {
        builder.user(user(1));
      }
      Token<TClient, TUser> token = builder.build();
      assertEquals(resource, store.save(token).resource());
      Token<TClient, TUser> read = store.getToken(token.accessToken().expose());
      assertNotNull(read);
      assertEquals(
          resource,
          read.resource(),
          "a store must retain the accepted target, not just return its input from save");
    }
  }

  /**
   * resource-bound refresh tokens: preserves the exact resource through save, getToken and
   * getRefreshToken.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "resource-bound refresh tokens: preserves the exact resource through save, getToken and getRefreshToken [contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]")
  default void preservesTheRefreshResourceThroughSave() throws Exception {
    String resource = supportedRefreshResource();
    assumeTrue(resource != null, "the store declares no supported refresh resource");
    TStore store = newStore();
    RefreshToken<TClient, TUser> token = boundMember(familyId(), resource);
    assertEquals(resource, store.saveRefreshToken(token).token().resource());
    RefreshToken<TClient, TUser> read = store.getRefreshToken(token.refreshToken().expose());
    assertNotNull(read);
    assertEquals(
        resource,
        read.token().resource(),
        "getRefreshToken must restore the binding, or refresh mints unbound tokens");
    Token<TClient, TUser> access = store.getToken(token.token().accessToken().expose());
    assertNotNull(access);
    assertEquals(resource, access.resource());
  }

  /**
   * resource-bound refresh tokens: preserves the exact resource on a rotation's successor and on
   * the rotated-out record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "resource-bound refresh tokens: preserves the exact resource on a rotation's successor and on the rotated-out record [contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]")
  default void preservesTheRefreshResourceThroughRotation() throws Exception {
    String resource = supportedRefreshResource();
    assumeTrue(resource != null, "the store declares no supported refresh resource");
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> current = boundMember(family, resource);
    store.saveRefreshToken(current);
    RefreshToken<TClient, TUser> next = boundMember(family, resource);
    RefreshToken<TClient, TUser> rotated = store.rotate(current, next);
    assertNotNull(rotated);
    assertEquals(resource, rotated.token().resource());
    RefreshToken<TClient, TUser> successor = store.getRefreshToken(next.refreshToken().expose());
    assertNotNull(successor);
    assertEquals(resource, successor.token().resource());
    Token<TClient, TUser> access = store.getToken(next.token().accessToken().expose());
    assertNotNull(access);
    assertEquals(resource, access.resource());
    RefreshToken<TClient, TUser> tombstone =
        store.getRevokedRefreshToken(current.refreshToken().expose());
    assertNotNull(tombstone);
    assertEquals(resource, tombstone.token().resource());
  }

  /**
   * save + getToken: round-trips an access-only token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getToken: round-trips an access-only token [contract:token-store/save-gettoken/round-trips-access-only-token]")
  default void roundTripsAnAccessOnlyToken() throws Exception {
    TStore store = newStore();
    String value = uuid();
    Instant expiresAt = clock().instant().plusSeconds(60);
    store.save(
        Token.<TClient, TUser>builder(Secret.of(value), client(1))
            .user(user(1))
            .accessTokenExpiresAt(expiresAt)
            .build());
    Token<TClient, TUser> fetched = store.getToken(value);
    assertNotNull(fetched);
    assertEquals(value, fetched.accessToken().expose());
    assertEquals(client(1).id(), fetched.client().id());
    TUser owner = fetched.user();
    assertNotNull(owner);
    assertEquals(user(1).id(), owner.id());
    assertEquals(expiresAt, fetched.accessTokenExpiresAt());
  }

  /**
   * save + getToken: returns undefined for an unknown access token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getToken: returns undefined for an unknown access token [contract:token-store/save-gettoken/returns-undefined-unknown-access-token]")
  default void returnsNothingForAnUnknownAccessToken() throws Exception {
    assertNull(newStore().getToken("nope"));
  }

  /**
   * save + getToken: finds nothing for the placeholder a secret prints, with a token saved.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getToken: finds nothing for the placeholder a secret prints, with a token saved [contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]")
  default void findsNoAccessTokenByThePlaceholder() throws Exception {
    TStore store = newStore();
    store.save(access(uuid()));
    assertNull(
        store.getToken(Secret.PLACEHOLDER),
        "a store that keyed tokens by the Secret's toString() keys every token by the placeholder");
  }

  /**
   * tokens with no user: round-trips a token with no user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "tokens with no user: round-trips a token with no user [contract:token-store/tokens-no-user/round-trips-token-no-user]")
  default void roundTripsATokenWithNoUser() throws Exception {
    TStore store = newStore();
    String value = uuid();
    store.save(Token.<TClient, TUser>builder(Secret.of(value), client(1)).build());
    Token<TClient, TUser> fetched = store.getToken(value);
    assertNotNull(fetched);
    assertEquals(client(1).id(), fetched.client().id());
    assertNull(fetched.user());
  }

  /**
   * tokens with no user: revokes a token with no user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "tokens with no user: revokes a token with no user [contract:token-store/tokens-no-user/revokes-token-no-user]")
  default void revokesATokenWithNoUser() throws Exception {
    TStore store = newStore();
    String value = uuid();
    store.save(Token.<TClient, TUser>builder(Secret.of(value), client(1)).build());
    assertTrue(store.revoke(value, TokenTypeHint.ACCESS_TOKEN));
    assertNull(store.getToken(value));
  }

  /**
   * save + getRefreshToken: round-trips a refresh token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getRefreshToken: round-trips a refresh token [contract:token-store/save-getrefreshtoken/round-trips-refresh-token]")
  default void roundTripsARefreshToken() throws Exception {
    TStore store = newStore();
    String refresh = uuid();
    store.saveRefreshToken(
        RefreshToken.of(
                Token.<TClient, TUser>builder(Secret.of(uuid()), client(1))
                    .user(user(1))
                    .accessTokenExpiresAt(clock().instant().plusSeconds(60))
                    .build(),
                Secret.of(refresh))
            .withRefreshTokenExpiresAt(clock().instant().plusSeconds(600)));
    RefreshToken<TClient, TUser> fetched = store.getRefreshToken(refresh);
    assertNotNull(fetched);
    assertEquals(refresh, fetched.refreshToken().expose());
    assertEquals(client(1).id(), fetched.token().client().id());
  }

  /**
   * save + getRefreshToken: returns undefined for an unknown refresh token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getRefreshToken: returns undefined for an unknown refresh token [contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]")
  default void returnsNothingForAnUnknownRefreshToken() throws Exception {
    assertNull(newStore().getRefreshToken("nope"));
  }

  /**
   * save + getRefreshToken: finds nothing for the placeholder a secret prints, with a refresh token
   * saved.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + getRefreshToken: finds nothing for the placeholder a secret prints, with a refresh token saved [contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]")
  default void findsNoRefreshTokenByThePlaceholder() throws Exception {
    TStore store = newStore();
    store.saveRefreshToken(member(familyId(), null));
    assertNull(
        store.getRefreshToken(Secret.PLACEHOLDER),
        "a store that keyed tokens by the Secret's toString() keys every token by the placeholder");
  }

  /**
   * revoke: revokes by access token value.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke: revokes by access token value [contract:token-store/revoke/revokes-access-token-string]")
  default void revokesByAccessTokenValue() throws Exception {
    TStore store = newStore();
    String value = uuid();
    store.save(access(value));
    assertTrue(store.revoke(value, TokenTypeHint.ACCESS_TOKEN));
    assertNull(store.getToken(value));
  }

  /**
   * revoke: revokes by refresh token value when tokenType is 'refresh_token'.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke: revokes by refresh token value when tokenType is 'refresh_token' [contract:token-store/revoke/revokes-refresh-token-string-hint]")
  default void revokesByRefreshTokenValue() throws Exception {
    TStore store = newStore();
    RefreshToken<TClient, TUser> token = RefreshToken.of(access(uuid()), Secret.of(uuid()));
    store.saveRefreshToken(token);
    assertTrue(store.revoke(token.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN));
    assertNull(store.getRefreshToken(token.refreshToken().expose()));
    assertNull(store.getToken(token.token().accessToken().expose()));
  }

  /**
   * revoke: returns false for an unknown token value.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke: returns false for an unknown token value [contract:token-store/revoke/returns-false-unknown-token-string]")
  default void revokeReturnsFalseForAnUnknownToken() throws Exception {
    assertFalse(newStore().revoke("missing", TokenTypeHint.ACCESS_TOKEN));
  }

  /**
   * revoke: answers true only for the call that removed a live token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke: answers true only for the call that removed a live token [contract:token-store/revoke/answers-true-only-call-removed]")
  default void revokeAnswersTrueOnlyForTheRemovingCall() throws Exception {
    TStore store = newStore();
    Token<TClient, TUser> token = access(uuid());
    String value = token.accessToken().expose();
    assertFalse(
        store.revoke(value, TokenTypeHint.ACCESS_TOKEN),
        "a token that was never saved was not revoked by this call");
    store.save(token);
    assertTrue(store.revoke(value, TokenTypeHint.ACCESS_TOKEN));
    assertFalse(store.revoke(value, TokenTypeHint.ACCESS_TOKEN));
  }

  /**
   * revoke: claims a saved refresh token for exactly one of several concurrent callers.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke: claims a saved refresh token for exactly one of several concurrent callers [contract:token-store/revoke/claims-saved-refresh-token-exactly]")
  default void revokeClaimsARefreshTokenForExactlyOneCaller() throws Exception {
    TStore store = newStore();
    RefreshToken<TClient, TUser> token = saveMember(store, familyId(), null);
    String value = token.refreshToken().expose();
    List<Boolean> claims =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS, i -> store.revoke(value, TokenTypeHint.REFRESH_TOKEN));
    assertEquals(
        1,
        claims.stream().filter(Boolean::booleanValue).count(),
        "a revoke that reads then deletes answers true to every overlapping caller");
    assertNull(store.getRefreshToken(value));
  }

  /**
   * revokeByUser: revokes every access and refresh token issued to the user and no one else's.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeByUser: revokes every access and refresh token issued to the user and no one else's [contract:token-store/revokebyuser/revokes-every-access-refresh-token]")
  default void revokeByUserEndsEveryTokenOfTheUser() throws Exception {
    TStore store = newStore();
    RefreshToken<TClient, TUser> first = saveMember(store, familyId(), null);
    RefreshToken<TClient, TUser> second = saveMember(store, familyId(), null);
    Token<TClient, TUser> accessOnly = access(uuid());
    store.save(accessOnly);
    RefreshToken<TClient, TUser> familyless = member(familyId(), null).withFamily(null, null);
    store.saveRefreshToken(familyless);
    RefreshToken<TClient, TUser> others = member(familyId(), null);
    others = others.withToken(others.token().toBuilder().user(user(2)).build());
    store.saveRefreshToken(others);

    assertTrue(store.revokeByUser(user(1).id()));
    for (RefreshToken<TClient, TUser> token : List.of(first, second, familyless)) {
      assertFalse(
          isLive(store, token),
          "revokeByUser must end every refresh token and access token issued to the user");
    }
    assertNull(
        store.getToken(accessOnly.accessToken().expose()),
        "revokeByUser must end an access token issued without a refresh token");
    assertTrue(isLive(store, others), "revokeByUser must leave another user's tokens live");
    assertFalse(
        store.revokeByUser(user(1).id()),
        "revokeByUser answers true only when it removed a live token");
  }

  /**
   * revokeByUser: keeps the user's families revoked after revokeByUser.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeByUser: keeps the user's families revoked after revokeByUser [contract:token-store/revokebyuser/keeps-users-families-revoked-after]")
  default void revokeByUserKeepsTheFamiliesRevoked() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> parent = saveMember(store, family, null);
    RefreshToken<TClient, TUser> successor = member(family, null);
    store.revokeByUser(user(1).id());
    assertNull(store.rotate(parent, successor), "a rotation after revokeByUser must not succeed");
    assertFalse(
        isLive(store, successor),
        "a successor a rotation saves after revokeByUser must be stored already revoked");
  }

  /**
   * revokeByUser: answers false for a user with no tokens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeByUser: answers false for a user with no tokens [contract:token-store/revokebyuser/answers-false-user-no-tokens]")
  default void revokeByUserAnswersFalseWithoutTokens() throws Exception {
    assertFalse(newStore().revokeByUser("no-such-user"));
  }

  /**
   * revokeCode: revokes every token issued under a given authorization code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes every token issued under a given authorization code [contract:token-store/revokecode/revokes-every-token-issued-under]")
  default void revokeCodeEndsEveryTokenOfTheCode() throws Exception {
    TStore store = newStore();
    String first = issueFromCode(store, "shared-code", null);
    String second = issueFromCode(store, "shared-code", null);
    assertTrue(store.revokeCode("shared-code", null, null));
    assertNull(store.getToken(first));
    assertNull(store.getToken(second));
  }

  /**
   * revokeCode: returns false when no tokens were issued for the code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: returns false when no tokens were issued for the code [contract:token-store/revokecode/returns-false-no-tokens-were]")
  default void revokeCodeReturnsFalseForAnUnusedCode() throws Exception {
    assertFalse(newStore().revokeCode("never-used", null, null));
  }

  /**
   * revokeCode: revokes nothing for a client other than the one the code's tokens were issued to.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing for a client other than the one the code's tokens were issued to [contract:token-store/revokecode/revokes-nothing-client-other-than]")
  default void revokeCodeRefusesAnotherClient() throws Exception {
    assumeTrue(revokeCodeChecksClient(), "revokeCode ignores the client");
    TStore store = newStore();
    String token = issueFromCode(store, "replayed-code", null);
    assertFalse(
        store.revokeCode("replayed-code", client(2), null),
        "a client that could never have redeemed the code must not revoke what it issued");
    assertNotNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes for the client the code's tokens were issued to, after another client was
   * refused.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes for the client the code's tokens were issued to, after another client was refused [contract:token-store/revokecode/revokes-client-codes-tokens-were]")
  default void revokeCodeRevokesForTheIssuedClient() throws Exception {
    assumeTrue(revokeCodeChecksClient(), "revokeCode ignores the client");
    TStore store = newStore();
    String token = issueFromCode(store, "replayed-code", null);
    store.revokeCode("replayed-code", client(2), null);
    assertTrue(store.revokeCode("replayed-code", client(1), null));
    assertNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes nothing in a rotated family for a client other than the one the code's
   * tokens were issued to.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing in a rotated family for a client other than the one the code's tokens were issued to [contract:token-store/revokecode/revokes-nothing-rotated-family-client]")
  default void revokeCodeKeepsARotatedFamilyFromAnotherClient() throws Exception {
    assumeTrue(revokeCodeChecksClient(), "revokeCode ignores the client");
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> issued =
        withCode(member(family, null), "rotated-replayed-code", null);
    store.saveRefreshToken(issued);
    RefreshToken<TClient, TUser> rotated = member(family, null);
    assertNotNull(store.rotate(issued, rotated));
    assertFalse(store.revokeCode("rotated-replayed-code", client(2), null));
    assertTrue(isLive(store, rotated), "the client check comes before any family is revoked");
  }

  /**
   * revokeCode: revokeCode ignores the presenting client - any client that presents a spent code
   * revokes its tokens (revokeCodeChecksClient: false).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokeCode ignores the presenting client — any client that presents a spent code revokes its tokens (revokeCodeChecksClient: false) [contract:token-store/revokecode/revokecode-ignores-presenting-client-any]")
  default void revokeCodeIgnoresTheClient() throws Exception {
    assumeFalse(revokeCodeChecksClient(), "revokeCode checks the client");
    abort(
        "not covered: any client that presents a spent code revokes its tokens, so a client that"
            + " sees a leaked code can end the session it started");
  }

  /**
   * revokeCode: revokes nothing for a codeVerifierHash other than the one the code's tokens were
   * saved with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing for a codeVerifierHash other than the one the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]")
  default void revokeCodeRefusesAnotherVerifier() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    TStore store = newStore();
    String token = issueFromCode(store, "bound-code", verifierHash());
    assertFalse(
        store.revokeCode("bound-code", client(1), verifierHash()),
        "a replay without the verifier that redeemed the code proves nothing");
    assertNotNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes for the codeVerifierHash the code's tokens were saved with, after another
   * was refused.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes for the codeVerifierHash the code's tokens were saved with, after another was refused [contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]")
  default void revokeCodeRevokesForTheSavedVerifier() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    TStore store = newStore();
    String hash = verifierHash();
    String token = issueFromCode(store, "bound-code", hash);
    store.revokeCode("bound-code", client(1), verifierHash());
    assertTrue(store.revokeCode("bound-code", client(1), hash));
    assertNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes nothing for another client that presents the codeVerifierHash the code's
   * tokens were saved with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing for another client that presents the codeVerifierHash the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-another-client-presents]")
  default void revokeCodeRefusesAnotherClientWithTheVerifier() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    assumeTrue(revokeCodeChecksClient(), "revokeCode ignores the client");
    TStore store = newStore();
    String hash = verifierHash();
    String token = issueFromCode(store, "bound-code", hash);
    assertFalse(
        store.revokeCode("bound-code", client(2), hash),
        "a matching verifier does not lift the client check");
    assertNotNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes nothing for a codeVerifierHash when the code's tokens were saved without
   * one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing for a codeVerifierHash when the code's tokens were saved without one [contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]")
  default void revokeCodeRefusesAVerifierForAnUnboundCode() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    TStore store = newStore();
    String token = issueFromCode(store, "unbound-code", null);
    assertFalse(
        store.revokeCode("unbound-code", client(1), verifierHash()),
        "a code redeemed without PKCE binds no verifier, so none a replay presents can match");
    assertNotNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes a code saved with a codeVerifierHash when none is passed, for a client that
   * authenticated.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes a code saved with a codeVerifierHash when none is passed, for a client that authenticated [contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]")
  default void revokeCodeRevokesWithoutAVerifier() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    TStore store = newStore();
    String token = issueFromCode(store, "bound-code", verifierHash());
    assertTrue(
        store.revokeCode("bound-code", client(1), null),
        "the grant omits the hash for a client that authenticated, where the client check suffices");
    assertNull(store.getToken(token));
  }

  /**
   * revokeCode: revokes nothing in a rotated family for a codeVerifierHash other than the one the
   * code's tokens were saved with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokes nothing in a rotated family for a codeVerifierHash other than the one the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]")
  default void revokeCodeKeepsARotatedFamilyFromAnotherVerifier() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCode ignores the verifier");
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> issued =
        withCode(member(family, null), "rotated-bound-code", verifierHash());
    store.saveRefreshToken(issued);
    RefreshToken<TClient, TUser> rotated = member(family, null);
    assertNotNull(store.rotate(issued, rotated));
    assertFalse(store.revokeCode("rotated-bound-code", client(1), verifierHash()));
    assertTrue(isLive(store, rotated), "the verifier check comes before any family is revoked");
  }

  /**
   * revokeCode: revokeCode ignores the presented verifier - a replay that names a public client,
   * with any verifier, revokes its spent code's tokens (revokeCodeChecksVerifier: false).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revokeCode: revokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes its spent code's tokens (revokeCodeChecksVerifier: false) [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]")
  default void revokeCodeIgnoresTheVerifier() throws Exception {
    assumeFalse(revokeCodeChecksVerifier(), "revokeCode checks the verifier");
    abort(
        "not covered: a replay that names a public client, with any verifier, revokes the tokens"
            + " issued from its spent code");
  }

  /**
   * refresh-token rotation family: keeps a rotated-out refresh token findable, with its family.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: keeps a rotated-out refresh token findable, with its family [contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]")
  default void keepsARevokedRefreshTokenFindable() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> token = saveMember(store, family, null);
    String value = token.refreshToken().expose();
    store.revoke(value, TokenTypeHint.REFRESH_TOKEN);
    assertNull(store.getRefreshToken(value), "a rotated-out token must no longer refresh");
    RefreshToken<TClient, TUser> revoked = store.getRevokedRefreshToken(value);
    assertNotNull(
        revoked,
        "a revoked refresh token must stay findable; deleting the row turns a replay into an"
            + " ordinary unknown token");
    assertEquals(family, revoked.familyId());
  }

  /**
   * refresh-token rotation family: does not report a live refresh token as revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: does not report a live refresh token as revoked [contract:token-store/refresh-token-rotation/does-not-report-live-refresh]")
  default void doesNotReportALiveTokenAsRevoked() throws Exception {
    TStore store = newStore();
    RefreshToken<TClient, TUser> token = saveMember(store, familyId(), null);
    assertNull(
        store.getRevokedRefreshToken(token.refreshToken().expose()),
        "reporting a live token as revoked turns every refresh into a detected replay");
  }

  /**
   * refresh-token rotation family: returns undefined for a refresh token that was never issued.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: returns undefined for a refresh token that was never issued [contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]")
  default void returnsNoTombstoneForANeverIssuedToken() throws Exception {
    assertNull(newStore().getRevokedRefreshToken("never-issued"));
  }

  /**
   * refresh-token rotation family: revokes every live member of a replayed token's family.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: revokes every live member of a replayed token's family [contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]")
  default void revokeFamilyEndsEveryLiveMember() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> first = saveMember(store, family, null);
    RefreshToken<TClient, TUser> second = saveMember(store, family, null);
    assertTrue(store.revokeFamily(family));
    assertNull(store.getRefreshToken(first.refreshToken().expose()));
    assertNull(store.getRefreshToken(second.refreshToken().expose()));
    assertNull(
        store.getToken(second.token().accessToken().expose()),
        "the family's access tokens die with it");
  }

  /**
   * refresh-token rotation family: leaves other families untouched.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: leaves other families untouched [contract:token-store/refresh-token-rotation/leaves-other-families-untouched]")
  default void revokeFamilyLeavesOtherFamilies() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> mine = saveMember(store, family, null);
    RefreshToken<TClient, TUser> theirs = saveMember(store, familyId(), null);
    store.revokeFamily(family);
    assertNull(store.getRefreshToken(mine.refreshToken().expose()));
    assertNotNull(
        store.getRefreshToken(theirs.refreshToken().expose()),
        "one compromised family must not sign every other session out");
  }

  /**
   * refresh-token rotation family: returns false when the family has no live tokens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: returns false when the family has no live tokens [contract:token-store/refresh-token-rotation/returns-false-family-has-no]")
  default void revokeFamilyReturnsFalseWithoutLiveTokens() throws Exception {
    assertFalse(newStore().revokeFamily(familyId()));
  }

  /**
   * refresh-token rotation family: rotates in one call: the parent is spent and stamped, the
   * successor live.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: rotates in one call: the parent is spent and stamped, the successor live [contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]")
  default void rotatesInOneCall() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> parent = saveMember(store, family, null);
    RefreshToken<TClient, TUser> next = member(family, null);
    Instant before = clock().instant();
    RefreshToken<TClient, TUser> rotated = store.rotate(parent, next);
    assertNotNull(rotated);
    assertEquals(next.refreshToken().expose(), rotated.refreshToken().expose());
    RefreshToken<TClient, TUser> successor = store.getRefreshToken(next.refreshToken().expose());
    assertNotNull(successor);
    assertEquals(family, successor.familyId());
    assertNotNull(store.getToken(next.token().accessToken().expose()));
    assertNull(store.getRefreshToken(parent.refreshToken().expose()));
    assertNull(
        store.getToken(parent.token().accessToken().expose()),
        "rotation ends the parent's access token");
    RefreshToken<TClient, TUser> tombstone =
        store.getRevokedRefreshToken(parent.refreshToken().expose());
    assertNotNull(tombstone);
    assertEquals(family, tombstone.familyId());
    Instant rotatedAt = tombstone.rotatedAt();
    assertTrue(
        rotatedAt != null
            && !rotatedAt.isBefore(before.minusSeconds(1))
            && !rotatedAt.isAfter(clock().instant().plusSeconds(1)),
        "rotate must stamp rotatedAt, or the replay grace and family revocation stop applying");
  }

  /**
   * refresh-token rotation family: refuses to rotate a refresh token that is no longer live,
   * persisting nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: refuses to rotate a refresh token that is no longer live, persisting nothing [contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]")
  default void refusesToRotateATokenNoLongerLive() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> parent = saveMember(store, family, null);
    RefreshToken<TClient, TUser> first = member(family, null);
    RefreshToken<TClient, TUser> second = member(family, null);
    RefreshToken<TClient, TUser> revokedParent = saveMember(store, family, null);
    RefreshToken<TClient, TUser> third = member(family, null);
    store.revoke(revokedParent.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN);
    assertNotNull(store.rotate(parent, first));
    assertNull(store.rotate(parent, second), "a refresh token is claimed once");
    assertNull(store.rotate(revokedParent, third));
    for (RefreshToken<TClient, TUser> refused : List.of(second, third)) {
      assertNull(store.getRefreshToken(refused.refreshToken().expose()));
      assertNull(store.getToken(refused.token().accessToken().expose()));
      assertNull(store.getRevokedRefreshToken(refused.refreshToken().expose()));
    }
  }

  /**
   * refresh-token rotation family: finds a rotated-out token's family, so revoking it ends the live
   * successor.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: finds a rotated-out token's family, so revoking it ends the live successor [contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]")
  default void findsARotatedOutTokensFamily() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> rotatedOut = saveMember(store, family, null);
    RefreshToken<TClient, TUser> successor = member(family, null);
    assertNotNull(store.rotate(rotatedOut, successor));
    RefreshToken<TClient, TUser> unrelated = saveMember(store, familyId(), null);
    RefreshToken<TClient, TUser> tombstone =
        store.getRevokedRefreshToken(rotatedOut.refreshToken().expose());
    assertNotNull(tombstone);
    assertEquals(family, tombstone.familyId(), "the tombstone must keep its family");
    assertNotNull(tombstone.rotatedAt(), "the tombstone must keep its rotation time");
    assertEquals(
        client(1).id(),
        tombstone.token().client().id(),
        "the endpoint revokes the family only for the client the token was issued to");
    assertTrue(store.revokeFamily(family));
    assertNull(store.getRefreshToken(successor.refreshToken().expose()));
    assertNull(store.getToken(successor.token().accessToken().expose()));
    assertNotNull(store.getRefreshToken(unrelated.refreshToken().expose()));
  }

  /**
   * refresh-token rotation family: revokes the rotated successors of a replayed code's tokens,
   * leaving other families live.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: revokes the rotated successors of a replayed code's tokens, leaving other families live [contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]")
  default void revokeCodeEndsRotatedSuccessors() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> issued = withCode(member(family, null), "rotated-code", null);
    store.saveRefreshToken(issued);
    RefreshToken<TClient, TUser> rotated = member(family, null);
    assertNotNull(store.rotate(issued, rotated));
    RefreshToken<TClient, TUser> latest = member(family, null);
    assertNotNull(store.rotate(rotated, latest));
    RefreshToken<TClient, TUser> unrelated = saveMember(store, familyId(), null);
    assertTrue(isLive(store, latest));
    assertTrue(
        store.revokeCode("rotated-code", client(1), null),
        "the replay ended a live token, so the grant must report it");
    assertNull(
        store.getRefreshToken(latest.refreshToken().expose()),
        "a rotated successor carries no code; revoke every live member of their families");
    assertNull(
        store.getToken(latest.token().accessToken().expose()),
        "the successor's access token ends with its family");
    assertFalse(store.hasLiveRefreshToken(family));
    assertNotNull(
        store.getRefreshToken(unrelated.refreshToken().expose()),
        "a replayed code must not end families it did not issue");
  }

  /**
   * refresh-token rotation family: leaves rotatedAt unset on a token revoked other than by
   * rotation.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: leaves rotatedAt unset on a token revoked other than by rotation [contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]")
  default void leavesRotatedAtUnsetOnARevokedToken() throws Exception {
    TStore store = newStore();
    RefreshToken<TClient, TUser> token = saveMember(store, familyId(), null);
    store.revoke(token.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN);
    RefreshToken<TClient, TUser> revoked =
        store.getRevokedRefreshToken(token.refreshToken().expose());
    assertNotNull(revoked);
    assertNull(
        revoked.rotatedAt(),
        "a revoked token that looks rotated gets the replay grace a signed-out session must never"
            + " have");
  }

  /**
   * refresh-token rotation family: reports whether a family still has a live refresh token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: reports whether a family still has a live refresh token [contract:token-store/refresh-token-rotation/reports-whether-family-still-has]")
  default void reportsWhetherAFamilyIsLive() throws Exception {
    TStore store = newStore();
    String family = familyId();
    String otherFamily = familyId();
    RefreshToken<TClient, TUser> token = saveMember(store, family, null);
    saveMember(store, otherFamily, null);
    assertTrue(store.hasLiveRefreshToken(family));
    store.revoke(token.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN);
    assertFalse(
        store.hasLiveRefreshToken(family),
        "a family whose last token was revoked has no successor to protect");
    assertTrue(store.hasLiveRefreshToken(otherFamily));
    assertFalse(store.hasLiveRefreshToken(familyId()));
  }

  /**
   * refresh-token rotation family: does not count an expired refresh token as live.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: does not count an expired refresh token as live [contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]")
  default void doesNotCountAnExpiredTokenAsLive() throws Exception {
    TStore store = newStore();
    String family = familyId();
    saveMember(store, family, clock().instant().minusSeconds(1));
    assertFalse(
        store.hasLiveRefreshToken(family),
        "an expired successor cannot be used, so a replay of its predecessor is no straggler");
  }

  /**
   * refresh-token rotation family: returns the tombstone of a token inside its replay grace, so
   * revoking it ends the successor.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: returns the tombstone of a token inside its replay grace, so revoking it ends the successor [contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]")
  default void returnsTheTombstoneInsideTheGrace() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> successor = member(family, null);
    RefreshToken<TClient, TUser> tombstone = rotateOut(store, family, successor);
    assertTrue(
        store.isWithinReplayGrace(tombstone, Duration.ofSeconds(60)),
        "a token rotated out a moment ago is inside a 60-second grace");
    assertTrue(store.revokeFamily(family));
    assertNull(store.getRefreshToken(successor.refreshToken().expose()));
  }

  /**
   * refresh-token rotation family: judges a rotated-out token inside a one-second grace, then
   * outside it once the second has passed.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refresh-token rotation family: judges a rotated-out token inside a one-second grace, then outside it once the second has passed [contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]")
  default void judgesTheGraceByElapsedTime() throws Exception {
    TStore store = newStore();
    String family = familyId();
    RefreshToken<TClient, TUser> tombstone = rotateOut(store, family, member(family, null));
    assertTrue(
        store.isWithinReplayGrace(tombstone, Duration.ofSeconds(1)),
        "a token rotated out a moment ago is inside a one-second grace");
    advance(Duration.ofMillis(1200));
    assertFalse(
        store.isWithinReplayGrace(tombstone, Duration.ofSeconds(1)),
        "a grace that answers true regardless of elapsed time turns reuse detection off");
    assertTrue(store.isWithinReplayGrace(tombstone, Duration.ofHours(1)));
  }
}

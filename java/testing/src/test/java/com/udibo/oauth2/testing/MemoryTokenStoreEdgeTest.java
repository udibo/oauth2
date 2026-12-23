package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** Paths of {@link MemoryTokenStore} the contract suites do not reach. */
class MemoryTokenStoreEdgeTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(
          MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);

  private int n;

  private Token<App, Person> token(Person user) {
    return Token.<App, Person>builder(Secret.of("at-" + n++), CLIENT).user(user).build();
  }

  private RefreshToken<App, Person> refresh(String family) {
    return RefreshToken.of(token(new Person("u1")), Secret.of("rt-" + n++))
        .withFamily(family, clock.instant());
  }

  @Test
  void revokesNothingForAnUnknownCodeOrUser() {
    assertFalse(store.revokeCode("unknown", null, null));
    store.save(Token.<App, Person>builder(Secret.of("clientOnly"), CLIENT).build());
    store.save(token(new Person("u2")));
    assertFalse(store.revokeByUser("u1"));
    assertNotNull(store.getToken("clientOnly"));
  }

  @Test
  void revokingAnAccessTokenEndsTheRefreshTokenIssuedWithIt() {
    RefreshToken<App, Person> paired = store.saveRefreshToken(refresh("f9"));
    RefreshToken<App, Person> other = store.saveRefreshToken(refresh("f10"));
    assertTrue(store.revoke(paired.token().accessToken().expose(), TokenTypeHint.ACCESS_TOKEN));
    assertNull(store.getRefreshToken(paired.refreshToken().expose()));
    assertNotNull(store.getRevokedRefreshToken(paired.refreshToken().expose()));
    assertNotNull(store.getRefreshToken(other.refreshToken().expose()));
    assertFalse(store.revoke(paired.token().accessToken().expose(), TokenTypeHint.ACCESS_TOKEN));
  }

  @Test
  void refusesToRotateAnUnknownEndedOrRevokedToken() {
    RefreshToken<App, Person> unknown = refresh("f0");
    assertNull(store.rotate(unknown, refresh("f0")));

    RefreshToken<App, Person> ended = store.saveRefreshToken(refresh("f1"));
    assertTrue(store.revoke(ended.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN));
    assertFalse(store.revoke(ended.refreshToken().expose(), TokenTypeHint.REFRESH_TOKEN));
    assertNull(store.rotate(ended, refresh("f1")));

    RefreshToken<App, Person> revoked = store.saveRefreshToken(refresh("f2"));
    assertTrue(store.revokeFamily("f2"));
    assertNull(store.rotate(revoked, refresh("f2")));

    RefreshToken<App, Person> live = store.saveRefreshToken(refresh("f3"));
    store.saveRefreshToken(refresh("f4"));
    assertTrue(store.revokeFamily("f4"));
    assertNull(store.rotate(live, refresh("f4")), "the successor's family is revoked");
    assertTrue(store.hasLiveRefreshToken("f3"));
    assertFalse(store.hasLiveRefreshToken("f5"));

    // A refresh token saved into a revoked family is stored dead, with no live access token.
    RefreshToken<App, Person> dead = store.saveRefreshToken(refresh("f2"));
    assertNull(store.getToken(dead.token().accessToken().expose()));
    assertEquals(
        dead.refreshToken().expose(),
        store.getRevokedRefreshToken(dead.refreshToken().expose()).refreshToken().expose());
  }

  @Test
  void handlesRefreshTokensWithoutAFamilyOrUser() {
    assertFalse(store.revoke("unknown", TokenTypeHint.REFRESH_TOKEN));
    store.saveRefreshToken(
        RefreshToken.of(
            Token.<App, Person>builder(Secret.of("at-client"), CLIENT).build(),
            Secret.of("rt-client")));
    assertFalse(store.revokeByUser("u1"));

    RefreshToken<App, Person> loose =
        store.saveRefreshToken(RefreshToken.of(token(new Person("u3")), Secret.of("rt-loose")));
    store.revokeFamily("revoked");
    assertNull(store.rotate(loose, refresh("revoked")));
    assertNotNull(
        store.rotate(loose, RefreshToken.of(token(new Person("u3")), Secret.of("rt-next"))));
  }
}

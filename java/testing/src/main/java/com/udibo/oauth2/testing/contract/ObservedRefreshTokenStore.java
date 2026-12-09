package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import java.time.Duration;
import org.jspecify.annotations.Nullable;

/** Forwards every call to a store, so a case can override one method to observe it. */
class ObservedRefreshTokenStore<C extends Client, U extends User>
    implements RefreshTokenStore<C, U> {
  private final RefreshTokenStore<C, U> store;

  ObservedRefreshTokenStore(RefreshTokenStore<C, U> store) {
    this.store = store;
  }

  @Override
  public @Nullable Token<C, U> getToken(String accessToken) throws Exception {
    return store.getToken(accessToken);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRefreshToken(String refreshToken) throws Exception {
    return store.getRefreshToken(refreshToken);
  }

  @Override
  public Token<C, U> save(Token<C, U> token) throws Exception {
    return store.save(token);
  }

  @Override
  public RefreshToken<C, U> saveRefreshToken(RefreshToken<C, U> token) throws Exception {
    return store.saveRefreshToken(token);
  }

  @Override
  public boolean revoke(String value, TokenTypeHint tokenType) throws Exception {
    return store.revoke(value, tokenType);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRevokedRefreshToken(String refreshToken) throws Exception {
    return store.getRevokedRefreshToken(refreshToken);
  }

  @Override
  public boolean revokeFamily(String familyId) throws Exception {
    return store.revokeFamily(familyId);
  }

  @Override
  public boolean revokeByUser(String userId) throws Exception {
    return store.revokeByUser(userId);
  }

  @Override
  public @Nullable RefreshToken<C, U> rotate(RefreshToken<C, U> current, RefreshToken<C, U> next)
      throws Exception {
    return store.rotate(current, next);
  }

  @Override
  public boolean hasLiveRefreshToken(String familyId) throws Exception {
    return store.hasLiveRefreshToken(familyId);
  }

  @Override
  public boolean isWithinReplayGrace(RefreshToken<C, U> tombstone, Duration grace)
      throws Exception {
    return store.isWithinReplayGrace(tombstone, grace);
  }
}

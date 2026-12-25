package com.udibo.oauth2.testing;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import org.jspecify.annotations.Nullable;

public abstract class ForwardingTokenStore<C extends Client, U extends User>
    implements TokenStore<C, U> {
  private final TokenStore<C, U> backing;

  protected ForwardingTokenStore(TokenStore<C, U> backing) {
    this.backing = backing;
  }

  @Override
  public @Nullable Token<C, U> getToken(String accessToken) throws Exception {
    return backing.getToken(accessToken);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRefreshToken(String refreshToken) throws Exception {
    return backing.getRefreshToken(refreshToken);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRevokedRefreshToken(String refreshToken) throws Exception {
    return backing.getRevokedRefreshToken(refreshToken);
  }

  @Override
  public Token<C, U> save(Token<C, U> token) throws Exception {
    return backing.save(token);
  }

  @Override
  public RefreshToken<C, U> saveRefreshToken(RefreshToken<C, U> token) throws Exception {
    return backing.saveRefreshToken(token);
  }

  @Override
  public boolean revoke(String value, TokenTypeHint tokenType) throws Exception {
    return backing.revoke(value, tokenType);
  }

  @Override
  public boolean revokeFamily(String familyId) throws Exception {
    return backing.revokeFamily(familyId);
  }

  @Override
  public boolean revokeByUser(String userId) throws Exception {
    return backing.revokeByUser(userId);
  }
}

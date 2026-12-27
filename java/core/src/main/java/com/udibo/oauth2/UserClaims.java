package com.udibo.oauth2;

import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Extra claims for a user's tokens, such as {@code name} or {@code email} when the scope allows.
 * {@link JwtTokenGenerator} merges them under the protocol claims of its access tokens: a protocol
 * claim of the same name always wins.
 *
 * <p>Keep it free of side effects: the token endpoint calls it before the token is saved, so it can
 * run for a request that is then refused, such as a code another request redeemed first.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
@FunctionalInterface
public interface UserClaims<TClient extends Client, TUser extends User> {
  /**
   * The claims for {@code user}'s token issued to {@code client} with {@code scope}. {@code
   * authenticationContext} is the credential's recorded authentication event: return its fields to
   * emit them, never a newer session's. {@code null} values are left out.
   *
   * @param user the resource owner
   * @param scope the granted scope, or {@code null}
   * @param client the client
   * @param authenticationContext the recorded authentication event, or {@code null}
   * @return the claims
   * @throws Exception any failure, which fails the token request
   */
  Map<String, ? extends @Nullable Object> claims(
      TUser user,
      @Nullable Scope scope,
      TClient client,
      @Nullable AuthenticationContext authenticationContext)
      throws Exception;
}

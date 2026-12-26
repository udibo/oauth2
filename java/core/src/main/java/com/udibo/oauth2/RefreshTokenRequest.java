package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a grant asks a {@link TokenGenerator} to mint as a refresh token. A token with no resource
 * owner is never issued one, so {@code user} is required.
 *
 * @param client the client the token is issued to
 * @param user the resource owner
 * @param scope the granted scope, or {@code null}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record RefreshTokenRequest<TClient extends Client, TUser extends User>(
    TClient client, TUser user, @Nullable Scope scope) {
  /** Checks the required fields. */
  public RefreshTokenRequest {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(user, "user");
  }
}

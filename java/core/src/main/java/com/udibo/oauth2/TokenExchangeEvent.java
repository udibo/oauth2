package com.udibo.oauth2;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * One token exchange outcome, for audit. It carries no token values, so it can be logged as it is.
 * The user, subject client, actor, scope and resource are present once the grant resolved them; a
 * refusal early in the request carries only what was known by then.
 *
 * @param issued whether a token was issued
 * @param client the authenticated client that asked
 * @param user the subject token's user, when it resolved, or {@code null}
 * @param subjectClientId the client the subject token was issued to, when it resolved, or {@code
 *     null}
 * @param actor the {@code act} claim of the issued token, or the one that was refused, or {@code
 *     null}
 * @param scope the scope issued or being checked, or {@code null}
 * @param resource the resource issued or being checked, or {@code null}
 * @param exchangedFrom the lowercase hex SHA-256 of the subject token, the value the issued token
 *     stores as {@code exchangedFrom}, once the subject token resolved, or {@code null}
 * @param expiresAt when the issued token expires, or {@code null}
 * @param error why the exchange was refused, or {@code null}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record TokenExchangeEvent<TClient extends Client, TUser extends User>(
    boolean issued,
    TClient client,
    @Nullable TUser user,
    @Nullable String subjectClientId,
    @Nullable ActorClaim actor,
    @Nullable Scope scope,
    @Nullable String resource,
    @Nullable String exchangedFrom,
    @Nullable Instant expiresAt,
    @Nullable Exception error) {
  /** Checks the client. */
  public TokenExchangeEvent {
    Objects.requireNonNull(client, "client");
  }
}

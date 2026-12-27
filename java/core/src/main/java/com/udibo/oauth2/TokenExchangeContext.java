package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a token exchange policy hook decides on. {@link #actor()} is the {@code act} claim the
 * issued token carries when the exchange is a delegation.
 *
 * @param client the authenticated client asking for the exchange
 * @param subject the subject token, as the token store resolved it
 * @param actorToken the actor token, when the request presented one, or {@code null}
 * @param actor the {@code act} claim a delegated token would carry
 * @param scope the scope the issued token would carry, or {@code null}
 * @param resource the resource the issued token would be bound to, or {@code null}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record TokenExchangeContext<TClient extends Client, TUser extends User>(
    TClient client,
    Token<TClient, TUser> subject,
    @Nullable Token<TClient, TUser> actorToken,
    ActorClaim actor,
    @Nullable Scope scope,
    @Nullable String resource) {
  /** Checks the required fields. */
  public TokenExchangeContext {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(actor, "actor");
  }
}

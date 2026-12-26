package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What {@link AuthorizationServer#handleEndSessionRequest} tells the application's {@link
 * EndSessionHandler}.
 *
 * @param request the logout request itself
 * @param client the relying party the logout names: from {@code client_id}, else from the first
 *     audience of a verified {@code id_token_hint}; {@code null} when the request named none, or
 *     one this server does not know
 * @param subject the {@code sub} of a verified {@code id_token_hint} (signed by one of the server's
 *     published keys, issued by this request's issuer, and not an access token), or {@code null}. A
 *     hint can be old or copied: compare it with the session the request carries, and never use it
 *     to choose which sessions to end
 * @param logoutHint the relying party's {@code logout_hint}, verbatim, or {@code null}. Unvalidated
 *     and unauthenticated: a suggestion for a chooser UI, never an identifier to end a session by
 * @param <TClient> the application's client type
 */
public record EndSessionContext<TClient extends Client>(
    HttpRequest request,
    @Nullable TClient client,
    @Nullable String subject,
    @Nullable String logoutHint) {
  /** Checks the request. */
  public EndSessionContext {
    Objects.requireNonNull(request, "request");
  }
}

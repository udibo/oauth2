package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a {@link UserAuthenticator} is told about an authorization request: its authentication
 * controls, plus the client, requested scope and redirect URI the server already validated. Render
 * a sign-in page from these fields, never from a framework's own parse of the query, which can read
 * a crafted query differently.
 *
 * @param authentication the request's authentication controls
 * @param client the registered client the request named, allowed the code grant
 * @param requestedScope the scope the request asked for, or {@code null}; the code may be issued
 *     for another scope, so show the granted scope from the consent handler
 * @param redirectUri where the response will be sent: the request's matched {@code redirect_uri},
 *     or the client's only registration when the request omitted it and that one is a literal
 * @param <TClient> the application's client type
 */
public record AuthorizeAuthenticationRequest<TClient extends Client>(
    AuthenticationRequest authentication,
    TClient client,
    @Nullable Scope requestedScope,
    String redirectUri) {
  /** Checks the required fields. */
  public AuthorizeAuthenticationRequest {
    Objects.requireNonNull(authentication, "authentication");
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(redirectUri, "redirectUri");
  }
}

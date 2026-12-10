package com.udibo.oauth2.examples.ownauth;

import org.jspecify.annotations.Nullable;

/**
 * The browser request the authorization server is answering on this thread: its IDP session, its
 * consent cookie and its query. {@link AuthorizeRequestFilter} binds it for {@code
 * /oauth2/authorize} and {@code /device}, so each code and device approval records the session that
 * granted it, and the consent handler, which the server does not hand the request, can read the
 * decision cookie.
 *
 * @param idpSession the live IDP session id, or {@code null}
 * @param consentId the {@code consent_id} cookie, or {@code null}
 * @param query the raw query string, or {@code null}
 */
public record IssuerSession(
    @Nullable String idpSession, @Nullable String consentId, @Nullable String query) {
  private static final ThreadLocal<@Nullable IssuerSession> CURRENT = new ThreadLocal<>();

  /** No request bound. */
  public static final IssuerSession NONE = new IssuerSession(null, null, null);

  /**
   * The request bound to this thread.
   *
   * @return the bound request, or {@link #NONE}
   */
  public static IssuerSession current() {
    IssuerSession bound = CURRENT.get();
    return bound == null ? NONE : bound;
  }

  /**
   * Binds {@code session} to this thread until the answer is closed.
   *
   * @param session what to bind
   * @return closes the binding, restoring what was bound before
   */
  public static Binding bind(IssuerSession session) {
    IssuerSession previous = CURRENT.get();
    CURRENT.set(session);
    return () -> {
      if (previous == null) {
        CURRENT.remove();
      } else {
        CURRENT.set(previous);
      }
    };
  }

  /** A binding that {@link #close} ends. */
  @FunctionalInterface
  public interface Binding extends AutoCloseable {
    @Override
    void close();
  }
}

package com.udibo.oauth2.identity;

import java.time.Duration;
import java.time.Instant;
import org.jspecify.annotations.Nullable;

/** Session helpers for the identity flows: the listing check and the recent-auth gate. */
public final class IdentitySessions {
  private IdentitySessions() {}

  /**
   * Whether a session service also lists sessions, to decide whether to offer the "where you're
   * signed in" screen.
   *
   * @param service the service
   * @return whether it implements {@link ListableSessionService}
   */
  public static boolean supportsListing(RevocableSessionService service) {
    return service instanceof ListableSessionService;
  }

  /**
   * Whether a session authenticated within {@code maxAge}: a recent-auth ("step-up") gate for
   * sensitive actions such as changing the password or email, deleting the account or adding MFA.
   * An unknown time ({@code null}, or at or before the epoch) is never recent. A time after {@code
   * now} (another server's clock running ahead) is recent only while it is within {@code maxAge} of
   * {@code now}, so a corrupt far-future time never passes.
   *
   * @param authenticatedAt when the session last actively authenticated, or {@code null}
   * @param maxAge how recent counts as fresh, such as 5 minutes
   * @param now the current time, from the caller's clock
   * @return whether the authentication is recent
   */
  public static boolean isRecentlyAuthenticated(
      @Nullable Instant authenticatedAt, Duration maxAge, Instant now) {
    if (authenticatedAt == null || !authenticatedAt.isAfter(Instant.EPOCH)) {
      return false;
    }
    return Duration.between(authenticatedAt, now).abs().compareTo(maxAge) <= 0;
  }
}

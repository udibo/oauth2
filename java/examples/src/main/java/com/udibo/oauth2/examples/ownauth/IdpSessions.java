package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * The embedded identity provider's own sign-in sessions.
 *
 * <p>Distinct from the BFF's session cookie: {@code idp_session} says who is signed in to the
 * identity provider (where the sign-in form lives), and the BFF's cookie holds the tokens issued to
 * the page. The IDP session outlives a BFF sign-out, as signing out of an app leaves a single
 * sign-on session alone.
 *
 * <p>A real app keeps these in a database, adds expiry and rotation, and protects the forms that
 * start them against cross-site posts.
 */
public final class IdpSessions {
  /** The IDP session cookie's name. */
  public static final String COOKIE = "idp_session";

  /**
   * Who signed in, when, and for which authorize request.
   *
   * @param userId the signed-in user
   * @param authTime when they signed in: the {@code auth_time}
   * @param signedInFor the authorize URL (path and query) the sign-in returned to, or {@code null}
   */
  public record SignedIn(String userId, Instant authTime, @Nullable String signedInFor) {}

  private final Map<String, SignedIn> sessions = new ConcurrentHashMap<>();
  private final Clock clock;

  /**
   * Sessions timed by {@code clock}.
   *
   * @param clock the clock
   */
  public IdpSessions(Clock clock) {
    this.clock = clock;
  }

  /**
   * The live session with id {@code id}.
   *
   * @param id the session id, or {@code null}
   * @return the session, or {@code null}
   */
  public @Nullable SignedIn read(@Nullable String id) {
    return id == null ? null : sessions.get(id);
  }

  /**
   * Whether the session {@code id} is still live: not ended by sign-out or revoked.
   *
   * @param id the session id
   * @return whether it is live
   */
  public boolean isLive(String id) {
    return sessions.containsKey(id);
  }

  /**
   * Opens a session for {@code userId}. Pass the {@code return_to} the sign-in redirects to as
   * {@code signedInFor}, so the authorize hook can tell a sign-in made for that request from an
   * older one.
   *
   * @param userId the user
   * @param signedInFor the URL the sign-in returns to, or {@code null}
   * @return the {@code Set-Cookie} value
   */
  public String start(String userId, @Nullable String signedInFor) {
    String id = Crypto.randomToken(16);
    sessions.put(id, new SignedIn(userId, clock.instant(), signedInFor));
    return COOKIE + "=" + id + "; Path=/; HttpOnly; SameSite=Lax";
  }

  /**
   * Ends the session {@code id}.
   *
   * @param id the session id, or {@code null}
   * @return the {@code Set-Cookie} value that deletes the cookie
   */
  public String end(@Nullable String id) {
    if (id != null) {
      sessions.remove(id);
    }
    return COOKIE + "=; Path=/; Max-Age=0";
  }

  /**
   * Ends {@code userId}'s sessions but {@code keep}.
   *
   * @param userId the user
   * @param keep the session to keep, or {@code null}
   * @return how many ended
   */
  public int revokeUser(String userId, @Nullable String keep) {
    int before = sessions.size();
    sessions
        .entrySet()
        .removeIf(e -> e.getValue().userId().equals(userId) && !e.getKey().equals(keep));
    return Math.max(0, before - sessions.size());
  }

  /**
   * Sets when the session {@code id} signed in, for tests of re-authentication.
   *
   * @param id the session id
   * @param authTime the new sign-in time
   */
  public void setAuthTime(String id, Instant authTime) {
    sessions.computeIfPresent(id, (key, r) -> new SignedIn(r.userId(), authTime, r.signedInFor()));
  }
}

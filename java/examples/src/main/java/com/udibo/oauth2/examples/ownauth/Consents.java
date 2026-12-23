package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * Consent decisions not yet taken. {@code POST /consent} records one server-side, once, bound to
 * the signed-in user, the client and the requested scope, under a short-lived {@code consent_id}
 * cookie scoped to {@code /oauth2}. The decision never rides the authorize URL: the client builds
 * that URL and could forge {@code ?consent=approve} on it.
 */
public final class Consents {
  /** The consent cookie's name. */
  public static final String COOKIE = "consent_id";

  /** How long a recorded decision stays usable. */
  public static final Duration TTL = Duration.ofSeconds(60);

  private record Pending(
      String userId, String clientId, String scope, boolean approved, Instant expiresAt) {}

  private final Map<String, Pending> pending = new ConcurrentHashMap<>();
  private final Clock clock;

  /**
   * Decisions timed by {@code clock}.
   *
   * @param clock the clock
   */
  public Consents(Clock clock) {
    this.clock = clock;
  }

  /**
   * Records a decision.
   *
   * @param userId who decided
   * @param clientId the client it is for
   * @param scope the raw {@code scope} parameter it is for
   * @param approved whether they approved
   * @return the decision's id
   */
  public String record(String userId, String clientId, String scope, boolean approved) {
    String id = Crypto.randomToken(16);
    pending.put(id, new Pending(userId, clientId, scope, approved, clock.instant().plus(TTL)));
    return id;
  }

  /**
   * Takes the decision {@code id}, once, if it is live and was made by {@code userId} for {@code
   * clientId} and the raw {@code scope} parameter.
   *
   * @param id the decision's id, or {@code null}
   * @param userId the signed-in user
   * @param clientId the client
   * @param scope the raw {@code scope} parameter
   * @return whether they approved, or {@code null} when there is no such decision
   */
  public @Nullable Boolean take(@Nullable String id, String userId, String clientId, String scope) {
    Pending record = id == null ? null : pending.remove(id);
    if (record == null
        || record.expiresAt().isBefore(clock.instant())
        || !record.userId().equals(userId)
        || !record.clientId().equals(clientId)
        || !record.scope().equals(scope)) {
      return null;
    }
    return record.approved();
  }
}

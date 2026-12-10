package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A code store that indexes each user's unexchanged codes, so a password reset can end a code
 * minted before it, and that lets a code exchange only while the IDP session that granted it is
 * live, so a code saved after a reset ended that session is refused too. A database keeps the user
 * and IDP session ids on the code row instead.
 */
public final class SessionBoundCodes implements AuthorizationCodeService<DemoClient, DemoUser> {
  private record Pending(Instant expiresAt, @Nullable String issuerSession) {}

  private final AuthorizationCodeService<DemoClient, DemoUser> codes;
  private final IdpSessions sessions;
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, Map<String, Pending>> pendingByUser = new HashMap<>();

  /**
   * Wraps {@code codes}, checking sessions in {@code sessions}.
   *
   * @param codes the plain code store
   * @param sessions the IDP sessions
   */
  public SessionBoundCodes(
      AuthorizationCodeService<DemoClient, DemoUser> codes, IdpSessions sessions) {
    this.codes = codes;
    this.sessions = sessions;
  }

  /**
   * Revokes every code issued to {@code userId} that is not exchanged yet.
   *
   * @param userId the user
   * @throws Exception when the store fails
   */
  public void revokeAllByUser(String userId) throws Exception {
    Map<String, Pending> pending;
    lock.lock();
    try {
      pending = pendingByUser.remove(userId);
    } finally {
      lock.unlock();
    }
    if (pending != null) {
      for (String code : List.copyOf(pending.keySet())) {
        codes.revoke(code);
      }
    }
  }

  @Override
  public Duration lifetime() {
    return codes.lifetime();
  }

  @Override
  public Clock clock() {
    return codes.clock();
  }

  @Override
  public @Nullable AuthorizationCode<DemoClient, DemoUser> get(String code) throws Exception {
    AuthorizationCode<DemoClient, DemoUser> found = codes.get(code);
    if (found == null) {
      return null;
    }
    String issuerSession;
    lock.lock();
    try {
      Pending pending = pendingByUser.getOrDefault(found.user().id(), Map.of()).get(code);
      issuerSession = pending == null ? null : pending.issuerSession();
    } finally {
      lock.unlock();
    }
    return issuerSession != null && sessions.isLive(issuerSession) ? found : null;
  }

  @Override
  public AuthorizationCode<DemoClient, DemoUser> save(AuthorizationCode<DemoClient, DemoUser> code)
      throws Exception {
    AuthorizationCode<DemoClient, DemoUser> saved = codes.save(code);
    Instant now = codes.clock().instant();
    lock.lock();
    try {
      Map<String, Pending> pending =
          pendingByUser.computeIfAbsent(saved.user().id(), id -> new HashMap<>());
      pending.values().removeIf(entry -> !entry.expiresAt().isAfter(now));
      pending.put(
          saved.code().expose(),
          new Pending(saved.expiresAt(), IssuerSession.current().idpSession()));
    } finally {
      lock.unlock();
    }
    return saved;
  }

  @Override
  public boolean revoke(String code) throws Exception {
    return codes.revoke(code);
  }
}

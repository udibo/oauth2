package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.TokenPolicy;
import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * The token policy: {@link DefaultTokenPolicy}'s lifetimes, every user token capped at the scope
 * its user may grant, whichever grant issues it, so no flow can issue a user more than they may
 * grant even if a page forgets to narrow it, and every client-credentials token capped at {@code
 * read write}.
 */
public final class DemoTokenPolicy implements TokenPolicy<DemoClient, DemoUser> {
  /** The most a client-credentials token may carry. */
  private static final Scope MACHINE_MAX_SCOPE = Scope.of("read", "write");

  private final DefaultTokenPolicy<DemoClient, DemoUser> defaults = DefaultTokenPolicy.create();

  /** Creates the policy. */
  public DemoTokenPolicy() {}

  @Override
  public ScopeDecision acceptedScope(
      DemoClient client, @Nullable DemoUser user, @Nullable Scope scope) throws Exception {
    if (scope == null) {
      return defaults.acceptedScope(client, user, scope);
    }
    // A machine client acting for itself never gets admin.
    Scope granted = scope.intersection(user == null ? MACHINE_MAX_SCOPE : user.maxScope());
    if (granted.isEmpty()) {
      return ScopeDecision.reject();
    }
    return granted.equals(scope) ? ScopeDecision.accept() : ScopeDecision.grant(granted);
  }

  @Override
  public @Nullable Instant accessTokenExpiresAt(
      DemoClient client, @Nullable DemoUser user, @Nullable Scope scope) throws Exception {
    return defaults.accessTokenExpiresAt(client, user, scope);
  }

  @Override
  public @Nullable Instant refreshTokenExpiresAt(
      DemoClient client, DemoUser user, @Nullable Scope scope) throws Exception {
    return defaults.refreshTokenExpiresAt(client, user, scope);
  }

  @Override
  public @Nullable Instant refreshTokenFamilyExpiresAt(
      DemoClient client, @Nullable DemoUser user, Instant familyCreatedAt, @Nullable Scope scope)
      throws Exception {
    return defaults.refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope);
  }
}

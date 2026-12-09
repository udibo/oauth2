package com.udibo.oauth2;

import java.util.Objects;

/**
 * What {@link TokenPolicy#acceptedScope} decides: grant the requested scope, grant a different one
 * in its place (such as a default when none was requested, RFC 6749 §3.3), or refuse with {@code
 * invalid_scope}.
 */
public sealed interface ScopeDecision {
  /** Grants the requested scope as it is. */
  record Accept() implements ScopeDecision {}

  /**
   * Grants {@code scope} in place of the requested one.
   *
   * @param scope the scope to grant
   */
  record Grant(Scope scope) implements ScopeDecision {
    /** Checks the scope. */
    public Grant {
      Objects.requireNonNull(scope, "scope");
    }
  }

  /** Refuses the request with {@code invalid_scope}. */
  record Reject() implements ScopeDecision {}

  /**
   * Grants the requested scope as it is.
   *
   * @return the decision
   */
  static ScopeDecision accept() {
    return new Accept();
  }

  /**
   * Grants {@code scope} in place of the requested one.
   *
   * @param scope the scope to grant
   * @return the decision
   */
  static ScopeDecision grant(Scope scope) {
    return new Grant(scope);
  }

  /**
   * Refuses with {@code invalid_scope}.
   *
   * @return the decision
   */
  static ScopeDecision reject() {
    return new Reject();
  }
}

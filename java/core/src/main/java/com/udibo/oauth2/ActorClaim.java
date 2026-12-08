package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * An RFC 8693 {@code act} claim: who is acting on the subject's behalf, and who they act for in
 * turn. A chain is at most {@link #MAX_DEPTH} actors deep.
 *
 * @param sub the acting party's subject
 * @param clientId the client the acting party used
 * @param act the actor this one acts for, or {@code null}
 */
public record ActorClaim(String sub, String clientId, @Nullable ActorClaim act) {
  /** The deepest actor chain the library accepts. */
  public static final int MAX_DEPTH = 8;

  /**
   * Checks the members and the chain's depth.
   *
   * @throws IllegalArgumentException when {@code sub} or {@code clientId} is empty, or the chain is
   *     deeper than {@link #MAX_DEPTH}
   */
  public ActorClaim {
    if (sub.isEmpty() || clientId.isEmpty()) {
      throw new IllegalArgumentException("an actor needs a subject and a client id");
    }
    int depth = 1;
    for (ActorClaim inner = act; inner != null; inner = inner.act()) {
      if (++depth > MAX_DEPTH) {
        throw new IllegalArgumentException("the actor chain is too deep");
      }
    }
  }
}

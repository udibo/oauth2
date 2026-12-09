package com.udibo.oauth2.identity;

import java.util.Objects;

/**
 * A started ceremony: send {@link #options()} to the browser and keep {@link #ceremonyId()}.
 *
 * @param ceremonyId the key the challenge is stored under. Bind it to the browser that started the
 *     ceremony (an HttpOnly cookie, a server session) and pass it back to the matching {@code
 *     finish*} call
 * @param options what the browser needs for {@code navigator.credentials}
 * @param <O> the options type
 */
public record PasskeyCeremony<O>(String ceremonyId, O options) {
  /** Checks the fields. */
  public PasskeyCeremony {
    Objects.requireNonNull(ceremonyId, "ceremonyId");
    Objects.requireNonNull(options, "options");
  }
}

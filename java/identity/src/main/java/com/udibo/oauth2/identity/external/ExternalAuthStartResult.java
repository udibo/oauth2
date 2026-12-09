package com.udibo.oauth2.identity.external;

import java.util.Objects;

/**
 * What {@link ExternalAuthFlow#start} answers: the URL to redirect to, and the state to keep until
 * the callback.
 *
 * @param url the provider's authorization URL
 * @param transientState the attempt's state, for {@link ExternalAuthFlow#finish}
 */
public record ExternalAuthStartResult(String url, ExternalAuthTransient transientState) {
  /**
   * Checks the fields.
   *
   * @param url the authorization URL
   * @param transientState the attempt's state
   */
  public ExternalAuthStartResult {
    Objects.requireNonNull(url, "url");
    Objects.requireNonNull(transientState, "transientState");
  }
}

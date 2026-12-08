package com.udibo.oauth2.http;

import java.time.Duration;

/**
 * The deadline and response size one outbound request is sent with.
 *
 * @param timeout the wall-clock budget for the whole exchange: connecting, sending, the response
 *     headers and the whole body; positive
 * @param maxResponseBytes the largest response body to read, in bytes; positive
 */
public record HttpLimits(Duration timeout, int maxResponseBytes) {
  /**
   * The largest authorization-server response (such as introspection) a client or resource server
   * reads: {@code max_response_bytes} in {@code spec/defaults.yaml}.
   */
  public static final int DEFAULT_MAX_RESPONSE_BYTES = 65536;

  /**
   * The largest discovery document or JWKS a client or resource server reads: {@code
   * max_key_set_bytes} in {@code spec/defaults.yaml}.
   */
  public static final int DEFAULT_MAX_KEY_SET_BYTES = 262144;

  /**
   * Checks the limits.
   *
   * @throws IllegalArgumentException when either limit is not positive
   */
  public HttpLimits {
    if (timeout.isNegative() || timeout.isZero()) {
      throw new IllegalArgumentException("timeout must be positive");
    }
    if (maxResponseBytes <= 0) {
      throw new IllegalArgumentException("maxResponseBytes must be positive");
    }
  }
}

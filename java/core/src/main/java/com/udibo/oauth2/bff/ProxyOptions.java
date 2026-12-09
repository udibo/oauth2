package com.udibo.oauth2.bff;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.http.HttpTransport;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Settings of a {@link BffProxy}.
 *
 * @param stripPrefix the mount prefix removed from the request path before it is appended to the
 *     upstream base: mounted at {@code /api/*} against {@code https://api.example/v1} with {@code
 *     /api}, {@code GET /api/things?page=2} goes to {@code https://api.example/v1/things?page=2};
 *     {@code null} appends the whole path
 * @param forwardHeaders the request headers forwarded upstream, matched case-insensitively, or
 *     {@code null} for {@link BffProxy#DEFAULT_FORWARD_HEADERS}; {@code Cookie}, {@code
 *     Authorization}, {@code Host}, the CSRF header and the hop-by-hop headers are dropped even
 *     when listed
 * @param retryOn401 whether a {@code 401} with an {@code error="invalid_token"} challenge is
 *     retried once after a refresh; never for a request with a body; {@code true} by default
 * @param transport the transport for upstream calls, or {@code null} for a {@code
 *     SocketHttpTransport} that reaches private addresses, since the target is configuration
 * @param timeout how long an upstream call may take; {@link DirectClient#DEFAULT_REQUEST_TIMEOUT}
 *     by default
 * @param maxResponseBytes the largest upstream response body read; {@link
 *     DirectClient#DEFAULT_MAX_RESOURCE_RESPONSE_BYTES} by default
 */
public record ProxyOptions(
    @Nullable String stripPrefix,
    @Nullable List<String> forwardHeaders,
    boolean retryOn401,
    @Nullable HttpTransport transport,
    Duration timeout,
    int maxResponseBytes) {
  /** Every setting at its default. */
  public static final ProxyOptions DEFAULTS =
      new ProxyOptions(
          null,
          null,
          true,
          null,
          DirectClient.DEFAULT_REQUEST_TIMEOUT,
          DirectClient.DEFAULT_MAX_RESOURCE_RESPONSE_BYTES);

  /**
   * Checks the settings.
   *
   * @throws IllegalArgumentException when the timeout or the response limit is not positive
   */
  public ProxyOptions {
    Objects.requireNonNull(timeout, "timeout");
    if (!timeout.isPositive() || maxResponseBytes < 1) {
      throw new IllegalArgumentException("the proxy timeout and response limit must be positive");
    }
    forwardHeaders = forwardHeaders == null ? null : List.copyOf(forwardHeaders);
  }

  /**
   * These settings with another mount prefix.
   *
   * @param stripPrefix the prefix, or {@code null}
   * @return the new settings
   */
  public ProxyOptions withStripPrefix(@Nullable String stripPrefix) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }

  /**
   * These settings with another forwarded-header list.
   *
   * @param forwardHeaders the headers, or {@code null} for the default list
   * @return the new settings
   */
  public ProxyOptions withForwardHeaders(@Nullable List<String> forwardHeaders) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }

  /**
   * These settings with the retry turned on or off.
   *
   * @param retryOn401 whether to retry an {@code invalid_token} answer
   * @return the new settings
   */
  public ProxyOptions withRetryOn401(boolean retryOn401) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }

  /**
   * These settings with another transport.
   *
   * @param transport the transport, or {@code null} for the default
   * @return the new settings
   */
  public ProxyOptions withTransport(@Nullable HttpTransport transport) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }

  /**
   * These settings with another timeout.
   *
   * @param timeout the timeout
   * @return the new settings
   */
  public ProxyOptions withTimeout(Duration timeout) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }

  /**
   * These settings with another response limit.
   *
   * @param maxResponseBytes the largest body read
   * @return the new settings
   */
  public ProxyOptions withMaxResponseBytes(int maxResponseBytes) {
    return new ProxyOptions(
        stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes);
  }
}

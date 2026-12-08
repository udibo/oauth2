package com.udibo.oauth2.http;

import org.jspecify.annotations.Nullable;

/**
 * Why an {@link HttpTransport} returned no response. The message names the failure and never the
 * request's headers, query or body.
 */
public final class HttpTransportException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The kind of failure, which decides the error the library reports for it. */
  public enum Kind {
    /** The exchange did not complete within {@link HttpLimits#timeout()}. */
    TIMEOUT,
    /** The response body was larger than {@link HttpLimits#maxResponseBytes()}. */
    RESPONSE_TOO_LARGE,
    /**
     * The transport refused to send the request, for example to a private address when private
     * networks are not allowed. A misconfiguration, not an outage.
     */
    REFUSED,
    /** The request could not be sent or its response could not be read. */
    FAILED
  }

  /** The kind of failure. */
  private final Kind kind;

  /**
   * A transport failure.
   *
   * @param kind the kind of failure
   * @param message what failed, without credentials
   * @param cause the underlying failure, or {@code null}
   */
  public HttpTransportException(Kind kind, String message, @Nullable Throwable cause) {
    super(message, cause);
    this.kind = kind;
  }

  /**
   * A transport failure with no underlying cause.
   *
   * @param kind the kind of failure
   * @param message what failed, without credentials
   */
  public HttpTransportException(Kind kind, String message) {
    this(kind, message, null);
  }

  /**
   * The kind of failure.
   *
   * @return the kind
   */
  public Kind kind() {
    return kind;
  }
}

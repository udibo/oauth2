package com.udibo.oauth2;

import java.io.Serial;
import java.util.Optional;
import java.util.OptionalInt;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth error that describes the library client's exchange with another server, not the caller's
 * request: an error response from an issuer, token, introspection or revocation endpoint, an
 * authorization callback's {@code error}, or a failure the client found in that exchange (a
 * malformed response, an issuer or state mismatch, a refused address, a timeout).
 *
 * <p>It is deliberately not an {@link OAuth2Exception} or an {@link
 * com.udibo.httperror.HttpException}: a server boundary answers it as an unexposed {@code
 * server_error} and never relays its code, description, URI or headers (rule 8 of the repository's
 * {@code PORTING.md}). Its text can come from the upstream server, so treat {@link #getMessage()}
 * as untrusted in logs.
 */
public class UpstreamOAuth2Exception extends RuntimeException {
  @Serial private static final long serialVersionUID = 1L;

  /** The code the upstream server sent, or {@code server_error} for a failure the client found. */
  @SuppressWarnings("serial") // ErrorCode values are an enum and a record of a String.
  private final ErrorCode code;

  /** The upstream {@code error_description}. */
  private final @Nullable String description;

  /** The upstream {@code error_uri}. */
  private final @Nullable String uri;

  /**
   * Creates an upstream error. The library's client builds every one through this constructor.
   *
   * @param code the code the upstream server sent, or {@code server_error} for a failure the client
   *     found itself
   * @param description the upstream {@code error_description}, or a description of the failure
   * @param uri the upstream {@code error_uri}
   * @param cause the underlying failure
   */
  public UpstreamOAuth2Exception(
      ErrorCode code,
      @Nullable String description,
      @Nullable String uri,
      @Nullable Throwable cause) {
    this(code, description, uri, cause, 0, null, -1);
  }

  /** HTTP status of a refused permission check, or zero if unavailable. */
  private final int upstreamStatus;

  /** Error identifier from the refused check, or null if missing or invalid. */
  private final @Nullable String upstreamCode;

  /** Numeric Retry-After delay in seconds, or -1 if unavailable. */
  private final int retryAfterSeconds;

  /**
   * Returns the refused permission check's HTTP status when known.
   *
   * @return the refused permission check's HTTP status when known
   */
  public OptionalInt upstreamStatus() {
    return upstreamStatus == 0 ? OptionalInt.empty() : OptionalInt.of(upstreamStatus);
  }

  /**
   * Returns the check endpoint's short error identifier when available.
   *
   * @return the check endpoint's short error identifier when available
   */
  public Optional<String> upstreamCode() {
    return Optional.ofNullable(upstreamCode);
  }

  /**
   * Returns a single numeric Retry-After delay if supplied.
   *
   * @return a single numeric Retry-After delay if supplied
   */
  public OptionalInt retryAfterSeconds() {
    return retryAfterSeconds < 0 ? OptionalInt.empty() : OptionalInt.of(retryAfterSeconds);
  }

  UpstreamOAuth2Exception(
      ErrorCode code,
      @Nullable String description,
      @Nullable String uri,
      @Nullable Throwable cause,
      int status,
      @Nullable String identifier,
      int delay) {
    super("upstream " + code.value() + (description == null ? "" : ": " + description), cause);
    upstreamStatus = status;
    upstreamCode = identifier;
    retryAfterSeconds = delay;
    this.code = code;
    this.description = description;
    this.uri = uri;
  }

  /**
   * The code the upstream server sent; an {@link ErrorCode.Other} when it sent one {@code
   * spec/errors.yaml} does not list.
   *
   * @return the code
   */
  public ErrorCode code() {
    return code;
  }

  /**
   * The upstream {@code error_description}, untrusted text.
   *
   * @return the description, or empty
   */
  public Optional<String> description() {
    return Optional.ofNullable(description);
  }

  /**
   * The upstream {@code error_uri}, untrusted text.
   *
   * @return the URI, or empty
   */
  public Optional<String> uri() {
    return Optional.ofNullable(uri);
  }
}

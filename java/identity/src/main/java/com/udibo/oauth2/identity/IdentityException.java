package com.udibo.oauth2.identity;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * An identity flow failure with a stable {@link IdentityErrorCode}. Throw it from a store (for
 * example {@link IdentityErrorCode#IDENTIFIER_TAKEN} on a duplicate) or from the application's own
 * validation. The message defaults to the code's wire form and must never hold a secret.
 */
public class IdentityException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The stable code. */
  private final IdentityErrorCode code;

  /** For {@link IdentityErrorCode#RATE_LIMITED}: how long until a retry, if known. */
  private final @Nullable Duration retryAfter;

  /**
   * An identity error whose message is the code's wire form.
   *
   * @param code the code
   */
  public IdentityException(IdentityErrorCode code) {
    this(code, null, null, null);
  }

  /**
   * An identity error with a message.
   *
   * @param code the code
   * @param message the message, or {@code null} for the code's wire form
   */
  public IdentityException(IdentityErrorCode code, @Nullable String message) {
    this(code, message, null, null);
  }

  /**
   * An identity error with a message and a cause.
   *
   * @param code the code
   * @param message the message, or {@code null} for the code's wire form
   * @param cause the cause, or {@code null}
   */
  public IdentityException(
      IdentityErrorCode code, @Nullable String message, @Nullable Throwable cause) {
    this(code, message, null, cause);
  }

  /**
   * An identity error with every field.
   *
   * @param code the code
   * @param message the message, or {@code null} for the code's wire form
   * @param retryAfter how long until a retry, or {@code null}
   * @param cause the cause, or {@code null}
   */
  public IdentityException(
      IdentityErrorCode code,
      @Nullable String message,
      @Nullable Duration retryAfter,
      @Nullable Throwable cause) {
    super(message == null ? Objects.requireNonNull(code, "code").value() : message, cause);
    this.code = Objects.requireNonNull(code, "code");
    this.retryAfter = retryAfter;
  }

  /**
   * A {@link IdentityErrorCode#RATE_LIMITED} error.
   *
   * @param retryAfter how long until the caller may retry
   * @return the error
   */
  public static IdentityException rateLimited(Duration retryAfter) {
    return new IdentityException(
        IdentityErrorCode.RATE_LIMITED,
        null,
        Objects.requireNonNull(retryAfter, "retryAfter"),
        null);
  }

  /**
   * The stable code a client switches on.
   *
   * @return the code
   */
  public IdentityErrorCode code() {
    return code;
  }

  /**
   * The HTTP status paired with the code.
   *
   * @return the status
   */
  public int status() {
    return code.status();
  }

  /**
   * How long until the caller may retry, for {@link IdentityErrorCode#RATE_LIMITED}.
   *
   * @return the duration, or empty when none was given
   */
  public Optional<Duration> retryAfter() {
    return Optional.ofNullable(retryAfter);
  }
}

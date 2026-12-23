package com.udibo.oauth2.identity.external;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A diagnosable failure of an external sign-in. Its message starts with the provider id ({@code
 * [google] ...}) and says what failed and the likely fix; provider-chosen text in it is bounded and
 * stripped of control characters.
 */
public final class ExternalAuthException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The id of the provider the failure belongs to. */
  private final String provider;

  /** Why it failed. */
  private final ExternalAuthErrorCode code;

  /**
   * A failure for {@code provider}; the message is prefixed with {@code [provider] }.
   *
   * @param provider the provider id
   * @param code why it failed
   * @param message what failed and the likely fix
   */
  public ExternalAuthException(String provider, ExternalAuthErrorCode code, String message) {
    this(provider, code, message, null);
  }

  /**
   * A failure for {@code provider} with the failure underneath.
   *
   * @param provider the provider id
   * @param code why it failed
   * @param message what failed and the likely fix
   * @param cause the failure underneath, or {@code null}
   */
  public ExternalAuthException(
      String provider, ExternalAuthErrorCode code, String message, @Nullable Throwable cause) {
    super("[" + Objects.requireNonNull(provider, "provider") + "] " + message, cause);
    this.provider = provider;
    this.code = Objects.requireNonNull(code, "code");
  }

  /**
   * The id of the provider the failure belongs to.
   *
   * @return the provider id
   */
  public String provider() {
    return provider;
  }

  /**
   * Why it failed.
   *
   * @return the code
   */
  public ExternalAuthErrorCode code() {
    return code;
  }
}

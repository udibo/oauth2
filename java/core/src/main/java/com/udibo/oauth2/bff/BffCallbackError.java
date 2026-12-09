package com.udibo.oauth2.bff;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Why a sign-in callback failed. {@code error} and {@code errorDescription} are fixed texts safe to
 * show; the authorization server's own description never reaches them.
 *
 * @param error the OAuth error code
 * @param errorDescription a fixed description
 * @param cause what failed, for logs, or {@code null}
 */
public record BffCallbackError(String error, String errorDescription, @Nullable Throwable cause) {
  /** Checks the texts are present. */
  public BffCallbackError {
    Objects.requireNonNull(error, "error");
    Objects.requireNonNull(errorDescription, "errorDescription");
  }
}

package com.udibo.oauth2.identity.external;

import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The optional inputs of {@link ExternalAuthFlow#start(String, ExternalAuthStart)}.
 *
 * @param scopes the scopes to request instead of the provider's defaults, or {@code null}
 * @param prompt the OIDC {@code prompt}, such as {@code select_account}, or {@code null}
 */
public record ExternalAuthStart(@Nullable List<String> scopes, @Nullable String prompt) {
  /** The provider's default scopes and no prompt. */
  public static final ExternalAuthStart DEFAULTS = new ExternalAuthStart(null, null);

  /**
   * Copies the scopes.
   *
   * @param scopes the scopes, or {@code null}
   * @param prompt the prompt, or {@code null}
   */
  public ExternalAuthStart {
    scopes = scopes == null ? null : List.copyOf(scopes);
  }

  /**
   * These options requesting {@code scopes} instead of the provider's defaults.
   *
   * @param scopes the scopes
   * @return the options
   */
  public ExternalAuthStart withScopes(List<String> scopes) {
    return new ExternalAuthStart(Objects.requireNonNull(scopes, "scopes"), prompt);
  }

  /**
   * These options sending {@code prompt}.
   *
   * @param prompt the prompt
   * @return the options
   */
  public ExternalAuthStart withPrompt(String prompt) {
    return new ExternalAuthStart(scopes, Objects.requireNonNull(prompt, "prompt"));
  }
}

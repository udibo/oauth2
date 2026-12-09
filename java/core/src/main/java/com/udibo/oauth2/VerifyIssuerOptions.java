package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * How {@link DirectClient} checks the issuer a sign-in names: the callback's {@code iss} and the ID
 * token's {@code iss}.
 *
 * @param origin the origin {@link AuthorizeOptions.Builder#origin(String)} moved the authorization
 *     endpoint to, or {@code null}; the issuer moved to that origin, path kept, is accepted as well
 *     as the issuer itself
 */
public record VerifyIssuerOptions(@Nullable String origin) {
  /** Accepts the issuer only. */
  public static final VerifyIssuerOptions DEFAULTS = new VerifyIssuerOptions(null);

  /**
   * Also accepts the issuer moved to {@code origin}.
   *
   * @param origin the origin the sign-in was moved to
   * @return the options
   */
  public static VerifyIssuerOptions atOrigin(String origin) {
    return new VerifyIssuerOptions(origin);
  }
}

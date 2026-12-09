package com.udibo.oauth2.identity;

/** Verifies a CAPTCHA token with the app's provider (Turnstile, hCaptcha and so on). */
@FunctionalInterface
public interface CaptchaProvider {
  /**
   * Verifies a token.
   *
   * @param token the token the client sent
   * @param context what the token may be checked against
   * @return the verdict
   * @throws Exception when the provider can't be reached; {@link Captcha#verify} then fails open or
   *     closed as configured
   */
  CaptchaVerifyResult verify(String token, CaptchaVerifyContext context) throws Exception;
}

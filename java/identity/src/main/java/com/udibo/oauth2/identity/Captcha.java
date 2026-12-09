package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/** Runs a request's CAPTCHA check against an optional provider. */
public final class Captcha {
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private Captcha() {}

  /**
   * Checks a token, failing open when the provider can't be reached.
   *
   * @param provider the provider, or {@code null} when CAPTCHA is off
   * @param token the token the client sent, or {@code null}
   * @param context what the token may be checked against
   * @return the outcome
   * @throws InterruptedException when the thread is interrupted inside the provider
   */
  public static CaptchaOutcome verify(
      @Nullable CaptchaProvider provider, @Nullable String token, CaptchaVerifyContext context)
      throws InterruptedException {
    return verify(provider, token, context, true);
  }

  /**
   * Checks a token.
   *
   * <p>With no provider the request passes unchallenged. With a provider and no token it fails. A
   * provider that throws is logged, and the request passes when {@code failOpen} is set, else
   * fails; either way the outcome is marked degraded.
   *
   * @param provider the provider, or {@code null} when CAPTCHA is off
   * @param token the token the client sent, or {@code null}
   * @param context what the token may be checked against
   * @param failOpen whether to let the request through when the provider fails
   * @return the outcome
   * @throws InterruptedException when the thread is interrupted inside the provider
   */
  public static CaptchaOutcome verify(
      @Nullable CaptchaProvider provider,
      @Nullable String token,
      CaptchaVerifyContext context,
      boolean failOpen)
      throws InterruptedException {
    Objects.requireNonNull(context, "context");
    if (provider == null) {
      return new CaptchaOutcome(CaptchaDecision.PASS, false, null, false);
    }
    if (token == null || token.isEmpty()) {
      return new CaptchaOutcome(CaptchaDecision.FAIL, true, null, false);
    }
    try {
      CaptchaVerifyResult result = provider.verify(token, context);
      return new CaptchaOutcome(
          result.success() ? CaptchaDecision.PASS : CaptchaDecision.FAIL,
          true,
          result.score(),
          false);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "captcha provider verify failed ({0}): {1}",
          failOpen ? "fail-open, allowing" : "fail-closed, refusing",
          e.getClass().getName());
      return new CaptchaOutcome(
          failOpen ? CaptchaDecision.PASS : CaptchaDecision.FAIL, true, null, true);
    }
  }
}

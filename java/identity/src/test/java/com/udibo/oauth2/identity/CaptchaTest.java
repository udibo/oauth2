package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class CaptchaTest {
  @Test
  void passesUnchallengedWithoutAProvider() throws Exception {
    assertEquals(
        new CaptchaOutcome(CaptchaDecision.PASS, false, null, false),
        Captcha.verify(null, null, CaptchaVerifyContext.EMPTY));
  }

  @Test
  void handsTheTokenAndContextToTheProvider() throws Exception {
    List<Object> seen = new ArrayList<>();
    CaptchaVerifyContext context = new CaptchaVerifyContext("203.0.113.5", "signup");
    CaptchaOutcome outcome =
        Captcha.verify(
            (token, ctx) -> {
              seen.add(token);
              seen.add(ctx);
              return new CaptchaVerifyResult(true, 0.9);
            },
            "tok",
            context);
    assertEquals(List.of("tok", context), seen);
    assertEquals(new CaptchaOutcome(CaptchaDecision.PASS, true, 0.9, false), outcome);
    assertTrue(outcome.passed());
  }

  @Test
  void failsATokenTheProviderRejects() throws Exception {
    CaptchaOutcome outcome =
        Captcha.verify(
            (token, ctx) -> new CaptchaVerifyResult(false, null),
            "tok",
            CaptchaVerifyContext.EMPTY);
    assertEquals(new CaptchaOutcome(CaptchaDecision.FAIL, true, null, false), outcome);
    assertFalse(outcome.passed());
  }

  @Test
  void failsAMissingOrEmptyTokenWithoutCallingTheProvider() throws Exception {
    CaptchaProvider never =
        (token, ctx) -> {
          throw new AssertionError("called");
        };
    CaptchaOutcome failed = new CaptchaOutcome(CaptchaDecision.FAIL, true, null, false);
    assertEquals(failed, Captcha.verify(never, null, CaptchaVerifyContext.EMPTY));
    assertEquals(failed, Captcha.verify(never, "", CaptchaVerifyContext.EMPTY));
  }

  @Test
  void failsOpenOrClosedOnAnOutage() throws Exception {
    CaptchaProvider down =
        (token, ctx) -> {
          throw new IllegalStateException("down");
        };
    assertEquals(
        new CaptchaOutcome(CaptchaDecision.PASS, true, null, true),
        Captcha.verify(down, "tok", CaptchaVerifyContext.EMPTY));
    assertEquals(
        new CaptchaOutcome(CaptchaDecision.FAIL, true, null, true),
        Captcha.verify(down, "tok", CaptchaVerifyContext.EMPTY, false));
  }

  @Test
  void rethrowsInterruption() {
    CaptchaProvider interrupted =
        (token, ctx) -> {
          throw new InterruptedException();
        };
    assertThrows(
        InterruptedException.class,
        () -> Captcha.verify(interrupted, "tok", CaptchaVerifyContext.EMPTY));
  }
}

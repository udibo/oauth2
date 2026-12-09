package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class DeliveryUrlsTest {
  private static final Secret T = Secret.of("t");

  @Test
  void embedsTheTokenOnThePath() {
    assertEquals(
        "https://app.example/reset-password?token=tok123",
        DeliveryUrls.buildTokenUrl("https://app.example", "/reset-password", Secret.of("tok123")));
  }

  @Test
  void supportsACustomParamAndAPrefixBase() {
    assertEquals(
        "https://app.example/app/verify?code=t",
        DeliveryUrls.buildTokenUrl("https://app.example/app/", "verify", T, "code"));
    assertEquals(
        "https://app.example/verify?token=t",
        DeliveryUrls.buildTokenUrl("https://app.example", "verify", T));
  }

  @Test
  void formEncodesTheToken() {
    assertEquals(
        "https://app.example/reset-password?token=a%2Fb%2Bc%3Dd+e*-._",
        DeliveryUrls.buildResetUrl("https://app.example", Secret.of("a/b+c=d e*-._")));
  }

  @Test
  void replacesAnExistingParamAndKeepsTheRest() {
    assertEquals(
        "https://app.example/x?a=1&b=two+words&token=t#frag",
        DeliveryUrls.buildTokenUrl(
            "https://app.example", "/x?a=1&token=old&&b=two%20words#frag", T));
    assertEquals(
        "https://app.example/x?flag=&token=t",
        DeliveryUrls.buildTokenUrl("https://app.example", "/x?flag", T));
  }

  @Test
  void usesDefaultPaths() {
    assertEquals(
        "https://app.example/verify-email?token=t",
        DeliveryUrls.buildVerificationUrl("https://app.example", T));
    assertEquals(
        "https://app.example/signin-link?token=t",
        DeliveryUrls.buildSignInUrl("https://app.example", T));
    assertEquals(
        "https://app.example/unlock-account?token=t",
        DeliveryUrls.buildUnlockUrl("https://app.example", T));
    assertEquals(
        "https://app.example/c?token=t",
        DeliveryUrls.buildUnlockUrl("https://app.example", T, "/c"));
    assertEquals(
        "https://app.example/c?token=t",
        DeliveryUrls.buildSignInUrl("https://app.example", T, "/c"));
    assertEquals(
        "https://app.example/c?token=t",
        DeliveryUrls.buildVerificationUrl("https://app.example", T, "/c"));
    assertEquals(
        "https://app.example/c?token=t",
        DeliveryUrls.buildResetUrl("https://app.example", T, "/c"));
  }

  @Test
  void refusesARelativeBase() {
    assertThrows(IllegalArgumentException.class, () -> DeliveryUrls.buildTokenUrl("/app", "/x", T));
    assertThrows(
        IllegalArgumentException.class, () -> DeliveryUrls.buildTokenUrl("mailto:a@b", "/x", T));
  }

  @Test
  void messagesKeepSecretsOutOfToString() {
    Instant at = Instant.parse("2026-01-01T00:00:00Z");
    DeliveryMessage link =
        new DeliveryMessage("a@example.com", null, Secret.of("raw-token"), "u1", at, null);
    CodeDeliveryMessage code =
        new CodeDeliveryMessage("a@example.com", Secret.of("482913"), "u1", at);
    assertFalse(link.toString().contains("raw-token"));
    assertFalse(code.toString().contains("482913"));
    assertNull(link.url());
  }

  @Test
  void hooksBuilderSetsEachHook() {
    DeliveryHook hook = message -> {};
    CodeDeliveryHook codeHook = message -> {};
    DeliveryHooks hooks =
        DeliveryHooks.builder()
            .sendEmailVerification(hook)
            .sendPasswordReset(hook)
            .sendAccountUnlock(hook)
            .sendSignInLink(hook)
            .sendSignInCode(codeHook)
            .build();
    assertSame(hook, hooks.sendEmailVerification());
    assertSame(hook, hooks.sendPasswordReset());
    assertSame(hook, hooks.sendAccountUnlock());
    assertSame(hook, hooks.sendSignInLink());
    assertSame(codeHook, hooks.sendSignInCode());
    assertEquals(DeliveryHooks.NONE, DeliveryHooks.builder().build());
  }
}

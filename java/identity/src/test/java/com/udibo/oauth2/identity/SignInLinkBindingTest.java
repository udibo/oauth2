package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SignInLinkBindingTest {
  private static String sha256(String text) throws Exception {
    return Crypto.base64urlEncode(
        MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void mintsANonceAndBindsLinksToItsHash() throws Exception {
    SignInLinkBinding minted = SignInLinkBinding.create();
    assertTrue(minted.nonce().expose().matches("^[A-Za-z0-9_-]{43}$"));
    assertEquals(sha256(minted.nonce().expose()), minted.binding());
    assertFalse(minted.binding().contains(minted.nonce().expose()));
    assertEquals("binding", SignInLinkBinding.PARAM);
  }

  @Test
  void givesEachBrowserWithoutANonceItsOwnBinding() {
    SignInLinkBinding first = SignInLinkBinding.create();
    SignInLinkBinding second = SignInLinkBinding.create(null);
    assertNotEquals(first.nonce().expose(), second.nonce().expose());
    assertNotEquals(first.binding(), second.binding());
  }

  @Test
  void keepsTheNonceABrowserHolds() {
    SignInLinkBinding first = SignInLinkBinding.create();
    SignInLinkBinding again = SignInLinkBinding.create(first.nonce());
    assertEquals(first.nonce().expose(), again.nonce().expose());
    assertEquals(first.binding(), again.binding());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "short",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
        ""
      })
  void replacesAMalformedHeldNonce(String held) {
    SignInLinkBinding minted = SignInLinkBinding.create(Secret.of(held));
    assertNotEquals(held, minted.nonce().expose());
    assertTrue(minted.nonce().expose().matches("^[A-Za-z0-9_-]{43}$"));
  }

  @Test
  void acceptsTheBrowserThatAsked() {
    SignInLinkBinding minted = SignInLinkBinding.create();
    assertTrue(SignInLinkBinding.verify(minted.nonce(), minted.binding()));
  }

  @Test
  void refusesABrowserWithoutANonceOrWithAnother() {
    SignInLinkBinding minted = SignInLinkBinding.create();
    assertFalse(SignInLinkBinding.verify(null, minted.binding()));
    assertFalse(SignInLinkBinding.verify(Secret.of(""), minted.binding()));
    assertFalse(SignInLinkBinding.verify(SignInLinkBinding.create().nonce(), minted.binding()));
  }

  @Test
  void refusesAMissingOrWrongBinding() {
    SignInLinkBinding minted = SignInLinkBinding.create();
    assertFalse(SignInLinkBinding.verify(minted.nonce(), null));
    assertFalse(SignInLinkBinding.verify(minted.nonce(), ""));
    assertFalse(SignInLinkBinding.verify(minted.nonce(), "abc"));
    assertFalse(SignInLinkBinding.verify(minted.nonce(), minted.nonce().expose()));
  }

  @Test
  void refusesAMalformedNonceEvenWithItsHash() throws Exception {
    assertFalse(SignInLinkBinding.verify(Secret.of("short"), sha256("short")));
  }

  @Test
  void keepsTheNonceOutOfToString() {
    SignInLinkBinding minted = SignInLinkBinding.create();
    assertFalse(minted.toString().contains(minted.nonce().expose()));
  }
}

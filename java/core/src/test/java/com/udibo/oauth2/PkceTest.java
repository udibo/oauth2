package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class PkceTest {
  /** conformance/vectors/pkce.json. */
  @TestFactory
  Stream<DynamicTest> pkceVectors() {
    Stream<DynamicTest> challenges =
        Fixtures.cases("pkce.json", "challenges").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "challenge: " + c.get("name"),
                    () -> {
                      Secret verifier = Secret.of((String) c.get("verifier"));
                      String challenge = (String) c.get("challenge");
                      String method = (String) c.get("method");
                      assertEquals(challenge, Pkce.codeChallenge(verifier));
                      assertTrue(Pkce.verifyCodeChallenge(verifier, challenge, method));
                      assertTrue(Pkce.verifyCodeChallenge(verifier, challenge, null));
                      assertFalse(Pkce.verifyCodeChallenge(verifier, challenge + "A", method));
                      assertFalse(Pkce.verifyCodeChallenge(verifier, challenge, "plain"));
                    }));
    Stream<DynamicTest> verifiers =
        Fixtures.cases("pkce.json", "verifiers").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "verifier: " + c.get("name"),
                    () -> {
                      String verifier = (String) c.get("verifier");
                      boolean valid = (Boolean) c.get("valid");
                      assertEquals(valid, Pkce.isValidCodeVerifier(verifier));
                      assertEquals(valid, Pkce.isValidCodeChallenge(verifier, null));
                      assertEquals(valid, Pkce.isValidCodeChallenge(verifier, "plain"));
                    }));
    return Stream.concat(challenges, verifiers);
  }

  @Test
  void generatedValues() {
    Secret verifier = Pkce.generateCodeVerifier();
    assertEquals(43, verifier.expose().length());
    assertTrue(Pkce.isValidCodeVerifier(verifier.expose()));
    assertFalse(verifier.matches(Pkce.generateCodeVerifier()));
    assertNotEquals(Pkce.generateState(), Pkce.generateState());
  }

  @Test
  void methods() {
    assertTrue(Pkce.isValidCodeChallenge("x", "other"));
    assertFalse(Pkce.isValidCodeChallenge("x", "S256"));
    assertNotNull(Pkce.challengeMethod(Pkce.CHALLENGE_METHODS, null));
    assertNull(Pkce.challengeMethod(Pkce.CHALLENGE_METHODS, "plain"));
    assertNull(Pkce.challengeMethod(Map.of(), "S256"));
    assertFalse(Pkce.verifyCodeChallenge(Secret.of("v"), "c", "other"));
  }
}

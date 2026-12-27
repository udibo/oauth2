package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class PasswordsTest {
  @TestFactory
  Stream<DynamicTest> nativeCredentials() {
    var reader = new MixedPasswordHasher();
    return Fixtures.cases("password-credentials.json", "cases").stream()
        .map(row -> {
          var stored = (java.util.Map<?, ?>) row.get("credential");
          var params = (java.util.Map<?, ?>) stored.get("params");
          var credential =
              new PasswordCredential(
                  Secret.of((String) stored.get("hash")),
                  Secret.of((String) stored.get("salt")),
                  new PasswordHashParams(
                      (String) params.get("algorithm"),
                      ((Number) params.get("iterations")).intValue(),
                      (String) params.get("settings")));
          return DynamicTest.dynamicTest(
              row.get("writer") + " " + params.get("algorithm"),
              () -> assertTrue(reader.verify(Secret.of((String) row.get("password")), credential)));
        });
  }

  @Test
  void nativeFormatDirectionIsExplicit() throws InterruptedException {
    var password = Secret.of("example owl");
    var reader = new MixedPasswordHasher();
    var forward = MixedPasswordHasher.writeArgon2id();
    var reverse = MixedPasswordHasher.migrateFromArgon2id();
    var old = reader.hash(password);
    assertTrue(forward.verify(password, old));
    assertTrue(forward.needsRehash(old));
    var argon = forward.hash(password);
    assertFalse(reader.verify(Secret.of("wrong"), argon));
    assertTrue(reader.verify(password, argon));
    assertFalse(reader.needsRehash(argon));
    assertFalse(forward.needsRehash(argon));
    assertTrue(reverse.needsRehash(argon));
    assertTrue(new PasswordIdentityService().verify(password, reverse.hash(password)));
    var malformed =
        new PasswordCredential(
            argon.hash(),
            argon.salt(),
            new PasswordHashParams("argon2id", 2, "v=19,m=99999999,p=1"));
    assertFalse(reader.verify(password, malformed));
  }

  /** conformance/vectors/pbkdf2.json: the salt is used as UTF-8, not hex-decoded. */
  @TestFactory
  Stream<DynamicTest> pbkdf2Vectors() {
    return Fixtures.cases("pbkdf2.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                c.get("salt") + " x" + c.get("iterations"),
                () -> {
                  Secret password = Secret.of((String) c.get("password"));
                  String salt = (String) c.get("salt");
                  int iterations = ((Number) c.get("iterations")).intValue();
                  Secret hash = Secret.of((String) c.get("hash"));
                  assertTrue(Passwords.hashPassword(password, salt, iterations).matches(hash));
                  assertTrue(Passwords.verifyPassword(password, salt, hash, iterations));
                  assertFalse(Passwords.verifyPassword(Secret.of("wrong"), salt, hash, iterations));
                  // A credential without params is the legacy 100,000 iterations.
                  PasswordCredential credential =
                      new PasswordCredential(
                          hash,
                          Secret.of(salt),
                          iterations == Passwords.LEGACY_PBKDF2_ITERATIONS
                              ? null
                              : new PasswordHashParams(Passwords.PBKDF2_SHA256, iterations));
                  assertTrue(new PasswordIdentityService().verify(password, credential));
                }));
  }

  /** RFC 6070-style checks for the other digests the legacy verifier uses. */
  @Test
  void derivesWithOtherDigestsAndLengths() {
    byte[] password = "password".getBytes(StandardCharsets.UTF_8);
    byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
    // RFC 6070 test vector 2 (SHA-1, 2 iterations, 20 bytes).
    assertEquals(
        "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        HexFormat.of().formatHex(Passwords.pbkdf2("HmacSHA1", password, salt, 2, 20)));
    // A length spanning two SHA-256 blocks keeps the first block's bytes.
    byte[] longer = Passwords.pbkdf2("HmacSHA256", password, salt, 1, 40);
    assertArrayEquals(
        Passwords.pbkdf2("HmacSHA256", password, salt, 1, 32), java.util.Arrays.copyOf(longer, 32));
    assertThrows(
        IllegalArgumentException.class,
        () -> Passwords.pbkdf2("HmacSHA256", password, salt, 0, 32));
    assertThrows(
        IllegalStateException.class, () -> Passwords.pbkdf2("HmacNope", password, salt, 1, 32));
  }

  @Test
  void encodesLoneSurrogatesAsReplacementCharacters() {
    assertArrayEquals(
        new byte[] {'a', (byte) 0xef, (byte) 0xbf, (byte) 0xbd, 'b'}, Passwords.utf8("a\ud800b"));
    assertTrue(
        Passwords.hashPassword(Secret.of("\ud800"), "s", 1)
            .matches(Passwords.hashPassword(Secret.of("�"), "s", 1)));
  }

  @Test
  void generatesHexSalts() {
    assertEquals(32, Passwords.generateSalt().length());
    assertEquals(8, Passwords.generateSalt(4).length());
    assertNotEquals(Passwords.generateSalt(), Passwords.generateSalt());
    assertTrue(Passwords.generateSalt().matches("[0-9a-f]{32}"));
  }

  @Test
  void refusesMismatchedDigestsAndBadIterations() {
    Secret password = Secret.of("pw");
    Secret hash = Passwords.hashPassword(password, "s", 2);
    assertFalse(Passwords.verifyPassword(password, "s", Secret.of("abcd"), 2));
    assertFalse(Passwords.verifyPassword(password, "s", hash, 3));
    assertFalse(Passwords.verifyPassword(password, "s", hash, 0));
  }

  @Test
  void mintsVerifiesAndAsksForRehash() {
    PasswordIdentityService low = new PasswordIdentityService(1000);
    PasswordIdentityService high = new PasswordIdentityService(2000);
    assertEquals(Passwords.DEFAULT_PBKDF2_ITERATIONS, new PasswordIdentityService().iterations());
    assertEquals(1000, low.iterations());
    Secret password = Secret.of("hunter22");
    PasswordCredential credential = low.hash(password);
    assertEquals(new PasswordHashParams(Passwords.PBKDF2_SHA256, 1000), credential.params());
    assertTrue(low.verify(password, credential));
    assertTrue(high.verify(password, credential));
    assertFalse(low.verify(Secret.of("hunter23"), credential));
    assertFalse(low.needsRehash(credential));
    assertTrue(high.needsRehash(credential));
    assertNotEquals(credential.salt().expose(), low.hash(password).salt().expose());

    PasswordCredential foreign =
        new PasswordCredential(
            credential.hash(), credential.salt(), new PasswordHashParams("argon2id", 1000));
    assertFalse(low.verify(password, foreign));
    assertTrue(low.needsRehash(foreign));

    PasswordCredential legacy = new PasswordCredential(credential.hash(), credential.salt(), null);
    assertTrue(new PasswordIdentityService().needsRehash(legacy));
    assertFalse(
        new PasswordIdentityService(Passwords.LEGACY_PBKDF2_ITERATIONS).needsRehash(legacy));
    assertThrows(IllegalArgumentException.class, () -> new PasswordIdentityService(0));
    assertEquals("PasswordIdentityService[iterations=1000]", low.toString());
  }

  @Test
  void fillsLowerCostVerificationToTheCurrentWorkBudget() {
    assertEquals(500_001, PasswordIdentityService.remainingIterations(600_000, 100_000));
    assertEquals(1, PasswordIdentityService.remainingIterations(600_000, 600_000));
    assertEquals(0, PasswordIdentityService.remainingIterations(600_000, 700_000));
  }

  @Test
  void neverPrintsTheHashOrSalt() {
    PasswordCredential credential = new PasswordIdentityService(1).hash(Secret.of("hunter22"));
    String printed = credential.toString();
    assertFalse(printed.contains(credential.hash().expose()));
    assertFalse(printed.contains(credential.salt().expose()));
    assertTrue(printed.contains(Secret.PLACEHOLDER));
    assertTrue(printed.contains("pbkdf2-sha256"));
    assertThrows(NullPointerException.class, () -> new PasswordHashParams(null, 1));
    assertThrows(
        NullPointerException.class, () -> new PasswordCredential(null, Secret.of("s"), null));
    assertThrows(
        NullPointerException.class, () -> new PasswordCredential(Secret.of("h"), null, null));
  }

  @Test
  void enforcesThePolicy() throws Exception {
    PasswordPolicy defaults = PasswordPolicy.defaults();
    assertEquals(8, defaults.minLength());
    assertEquals(256, defaults.maxLength());
    assertTrue(defaults.check(Secret.of("12345678")).ok());
    assertEquals(
        List.of("Password must be at least 8 characters."),
        defaults.check(Secret.of("1234567")).issues());

    PasswordPolicy policy =
        PasswordPolicy.builder()
            .minLength(2)
            .maxLength(4)
            .validator(p -> p.expose().contains("x") ? "No x." : null)
            .validator(p -> "")
            .build();
    assertEquals(
        List.of("Password must be at most 4 characters.", "No x."),
        policy.check(Secret.of("xxxxx")).issues());
    IdentityException weak =
        assertThrows(IdentityException.class, () -> policy.enforce(Secret.of("xxxxx")));
    assertEquals(IdentityErrorCode.WEAK_PASSWORD, weak.code());
    assertEquals("Password must be at most 4 characters. No x.", weak.getMessage());
    policy.enforce(Secret.of("abc"));

    IllegalStateException failure = new IllegalStateException("breach api down");
    PasswordPolicy broken =
        PasswordPolicy.builder()
            .validator(p -> {
              throw failure;
            })
            .build();
    IdentityException wrapped =
        assertThrows(IdentityException.class, () -> broken.enforce(Secret.of("12345678")));
    assertEquals("Password could not be validated.", wrapped.getMessage());
    assertEquals(failure, wrapped.getCause());

    IdentityException own = new IdentityException(IdentityErrorCode.CAPTCHA_FAILED);
    PasswordPolicy passing =
        PasswordPolicy.builder()
            .validator(p -> {
              throw own;
            })
            .build();
    assertEquals(own, assertThrows(IdentityException.class, () -> passing.enforce(Secret.of("a"))));

    PasswordPolicy interrupted =
        PasswordPolicy.builder()
            .validator(p -> {
              throw new InterruptedException();
            })
            .build();
    assertThrows(InterruptedException.class, () -> interrupted.enforce(Secret.of("12345678")));
    assertThrows(NullPointerException.class, () -> PasswordPolicy.builder().validator(null));
  }
}

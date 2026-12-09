package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class MemoryHardVerifiersTest {
  private static final String BCRYPT =
      "$2b$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm";
  private static final String ARGON2 =
      "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
  private static final String SCRYPT =
      "$scrypt$ln=10,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk";

  private static boolean verify(LegacyPasswordVerifier verifier, String password, String phc)
      throws Exception {
    return verifier.verify(Secret.of(password), Secret.of(phc));
  }

  private static boolean can(LegacyPasswordVerifier verifier, String phc) {
    return verifier.canVerify(Secret.of(phc));
  }

  private static String phcSalt(int bytes) {
    byte[] b = new byte[bytes];
    Arrays.fill(b, (byte) 3);
    return Base64.getEncoder().withoutPadding().encodeToString(b);
  }

  /** conformance/vectors/legacy-password-hashes.json, every format Java ships a verifier for. */
  @TestFactory
  Stream<DynamicTest> legacyVectors() {
    Map<String, LegacyPasswordVerifier> verifiers =
        Map.of(
            "bcrypt", new BcryptVerifier(),
            "argon2", new Argon2Verifier(),
            "scrypt", new ScryptVerifier());
    return Stream.of("bcrypt", "argon2", "scrypt")
        .flatMap(format ->
            Fixtures.cases("legacy-password-hashes.json", format).stream()
                .map(c ->
                    DynamicTest.dynamicTest(
                        format + ": " + c.get("name"),
                        () -> {
                          LegacyPasswordVerifier verifier = verifiers.get(format);
                          String hash = (String) c.get("hash");
                          assertTrue(can(verifier, hash), "recognized");
                          assertEquals(
                              c.get("matches"), verify(verifier, (String) c.get("password"), hash));
                        })));
  }

  @Test
  void refusesAChecksPastTheConcurrencyLimit() throws Exception {
    List<LegacyPasswordVerifier> verifiers =
        List.of(
            BcryptVerifier.builder().maxConcurrent(1).build(),
            Argon2Verifier.builder().maxConcurrent(1).build(),
            ScryptVerifier.builder().maxConcurrent(1).build());
    List<String> hashes = List.of(BCRYPT, ARGON2, SCRYPT);
    for (int i = 0; i < verifiers.size(); i++) {
      LegacyPasswordVerifier verifier = verifiers.get(i);
      VerifySlots slots = slots(verifier);
      slots.take("held");
      String hash = hashes.get(i);
      PasswordNotCheckedException refused =
          assertThrows(PasswordNotCheckedException.class, () -> verify(verifier, "wrong", hash));
      assertEquals(
          verifier.id() + " verifier is at its limit of 1 concurrent checks", refused.getMessage());
      // A hash it does not recognize declines without a slot.
      assertFalse(verify(verifier, "wrong", "$unknown$x"));
      slots.release();
      assertFalse(verify(verifier, "wrong", hash));
      assertTrue(verify(verifier, "password", hash));
    }
  }

  private static VerifySlots slots(LegacyPasswordVerifier verifier) {
    return switch (verifier) {
      case BcryptVerifier b -> b.slots();
      case Argon2Verifier a -> a.slots();
      case ScryptVerifier s -> s.slots();
      default -> throw new AssertionError();
    };
  }

  @Test
  void hasDefaultIdsAndRefusesBadLimits() {
    assertEquals("bcrypt", new BcryptVerifier().id());
    assertEquals("php", BcryptVerifier.builder().id("php").build().id());
    assertEquals("argon2", new Argon2Verifier().id());
    assertEquals("argon2id", Argon2Verifier.builder().id("argon2id").build().id());
    assertEquals("scrypt", new ScryptVerifier().id());
    assertEquals("firebase", ScryptVerifier.builder().id("firebase").build().id());
    assertEquals(
        "BcryptVerifier[id=bcrypt, maxCost=15, maxConcurrent=4]", new BcryptVerifier().toString());
    assertEquals("Argon2Verifier[id=argon2, maxConcurrent=4]", new Argon2Verifier().toString());
    assertEquals("ScryptVerifier[id=scrypt, maxConcurrent=4]", new ScryptVerifier().toString());
    assertThrows(IllegalArgumentException.class, () -> BcryptVerifier.builder().maxConcurrent(0));
    assertThrows(IllegalArgumentException.class, () -> Argon2Verifier.builder().maxConcurrent(0));
    assertThrows(IllegalArgumentException.class, () -> ScryptVerifier.builder().maxConcurrent(0));
    assertThrows(IllegalArgumentException.class, () -> new VerifySlots(0));
    assertThrows(IllegalArgumentException.class, () -> BcryptVerifier.builder().maxCost(32));
    assertThrows(IllegalArgumentException.class, () -> BcryptVerifier.builder().maxCost(3));
    assertThrows(NullPointerException.class, () -> BcryptVerifier.builder().id(null));
    assertThrows(NullPointerException.class, () -> Argon2Verifier.builder().id(null));
    assertThrows(NullPointerException.class, () -> ScryptVerifier.builder().id(null));
  }

  @Test
  void declinesBcrypt2xMalformedAndOutOfRangeHashes() throws Exception {
    BcryptVerifier verifier = new BcryptVerifier();
    for (String hash :
        List.of(
            BCRYPT.replaceFirst("\\$2b\\$", "\\$2x\\$"),
            BCRYPT.replaceFirst("\\$2b\\$", "\\$2c\\$"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$03\\$"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$16\\$"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$4a\\$"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$+4\\$"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$0a\\$"),
            BCRYPT.replaceFirst("^\\$", "x"),
            BCRYPT.replaceFirst("^\\$2", "\\$3"),
            BCRYPT.replaceFirst("\\$2b\\$", "\\$2bb"),
            BCRYPT.replaceFirst("\\$04\\$", "\\$04x"),
            BCRYPT.substring(0, 59),
            BCRYPT + "a",
            BCRYPT.replaceFirst("h", "!"),
            BCRYPT.replaceFirst("h", "é"),
            "pbkdf2_sha256$" + BCRYPT,
            "")) {
      assertFalse(can(verifier, hash), hash);
      assertFalse(verify(verifier, "password", hash), hash);
    }
  }

  @Test
  void capsTheBcryptCostAndChecksTheSaltsSpareBits() throws Exception {
    String cost15 = BCRYPT.replaceFirst("\\$04\\$", "\\$15\\$");
    String cost16 = BCRYPT.replaceFirst("\\$04\\$", "\\$16\\$");
    assertTrue(can(new BcryptVerifier(), cost15));
    assertFalse(can(new BcryptVerifier(), cost16));
    assertTrue(can(BcryptVerifier.builder().maxCost(16).build(), cost16));
    assertFalse(
        can(
            BcryptVerifier.builder().maxCost(4).build(),
            BCRYPT.replaceFirst("\\$04\\$", "\\$05\\$")));
    assertFalse(
        verify(
            new BcryptVerifier(),
            "password",
            "$2b$04$abcdefghijklmnopqrstuvghE8Ev8uGFaUgY2cNEySvxngrb/Jzdm"));
  }

  @Test
  void declinesUnknownArgon2IdsVersionsAndParameters() throws Exception {
    Argon2Verifier verifier = new Argon2Verifier();
    for (String hash :
        List.of(
            ARGON2.replace("argon2id", "argon2x"),
            ARGON2.replace("v=19", "v=18"),
            ARGON2.replace("m=65536,t=2,p=1", "m=65536,t=2"),
            ARGON2.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,keyid=8PDw8A"),
            ARGON2.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,data=Dw8PDw8P"),
            ARGON2.replace("m=65536,t=2,p=1", "m=65536,t=2,q=1"),
            ARGON2.replace("m=65536", "m=+65536"),
            ARGON2.replace("m=65536", "m="),
            ARGON2.replace("t=2", "t=0"),
            ARGON2.replace("p=1", "p=0"),
            ARGON2.replace("m=65536", "m=7"),
            ARGON2.replace("m=65536", "m=99999999999"),
            ARGON2.replace("$c29tZXNhbHQ$", "$c2FsdA$"),
            ARGON2.replace("$c29tZXNhbHQ$", "$$"),
            ARGON2.replace("$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "$CTFhFdXPJO1aFaMaO6Mm"),
            ARGON2.replace("$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", ""),
            ARGON2.replace("v=19", "x=19"),
            ARGON2.replace("$c29tZXNhbHQ$", "$c2-tZXNhbHQ$"),
            "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$",
            ARGON2 + "A".repeat(2048))) {
      assertFalse(can(verifier, hash), hash);
      assertFalse(verify(verifier, "password", hash), hash);
    }
  }

  @Test
  void declinesLenientArgon2Forms() {
    Argon2Verifier verifier = new Argon2Verifier();
    assertTrue(can(verifier, ARGON2));
    assertTrue(can(verifier, ARGON2.replace("m=65536,t=2,p=1", "t=2,p=1,m=65536")));
    assertTrue(can(verifier, ARGON2.replace("v=19", "v=16")));
    assertTrue(can(verifier, ARGON2.replace("$v=19", "")));
    for (String hash :
        List.of(
            ARGON2 + "$extra",
            ARGON2.replace("m=65536,t=2,p=1", "m=1,t=2,p=1,m=65536"),
            ARGON2.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,junk"),
            ARGON2.replace("v=19", "v=+19"),
            ARGON2.replace("v=19", "v=019"),
            ARGON2.replace("m=65536", "m=065536"),
            ARGON2.replace("c29tZXNhbHQ", "c29tZXNhbHQ="),
            ARGON2.replace("c29tZXNhbHQ", phcSalt(1100)))) {
      assertFalse(can(verifier, hash), hash);
    }
  }

  @Test
  void capsArgon2MemoryPassesAndLanes() {
    Argon2Verifier verifier = new Argon2Verifier();
    assertTrue(can(verifier, ARGON2.replace("m=65536", "m=262144")));
    assertFalse(can(verifier, ARGON2.replace("m=65536", "m=262145")));
    assertTrue(can(verifier, ARGON2.replace("t=2", "t=10")));
    assertFalse(can(verifier, ARGON2.replace("t=2", "t=11")));
    assertTrue(can(verifier, ARGON2.replace("p=1", "p=16")));
    assertFalse(can(verifier, ARGON2.replace("p=1", "p=17")));
    assertFalse(can(Argon2Verifier.builder().maxMemoryKib(65535).build(), ARGON2));
    assertFalse(can(Argon2Verifier.builder().maxIterations(1).build(), ARGON2));
    assertFalse(
        can(Argon2Verifier.builder().maxParallelism(1).build(), ARGON2.replace("p=1", "p=2")));
  }

  @Test
  void declinesUnknownScryptIdsVersionsAndParameters() throws Exception {
    ScryptVerifier verifier = new ScryptVerifier();
    for (String hash :
        List.of(
            SCRYPT.replace("$scrypt$", "$scrypt2$"),
            SCRYPT.replace("$scrypt$", "$scrypt$v=1$"),
            SCRYPT.replace("ln=10,r=8,p=1", "ln=10,r=8"),
            SCRYPT.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,x=1"),
            SCRYPT.replace("ln=10,r=8,p=1", "n=1024,r=8,p=1"),
            SCRYPT.replace("ln=10", "ln=0"),
            SCRYPT.replace("ln=10", "ln=64"),
            SCRYPT.replace("ln=10", "ln=31"),
            SCRYPT.replace("r=8", "r=0"),
            SCRYPT.replace("p=1", "p=0"),
            SCRYPT.replace("r=8", "r=-8"),
            SCRYPT.replace("$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk", "$mY+0WQT2BY9S6u9B7FUL"),
            SCRYPT.replace("$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk", ""),
            SCRYPT.replace("$TmFDbC1zYWx0LTE2Ynl0ZQ$", "$Tm-DbC1zYWx0LTE2Ynl0ZQ$"),
            "$scrypt$ln=10,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$",
            SCRYPT + "A".repeat(2048))) {
      assertFalse(can(verifier, hash), hash);
      assertFalse(verify(verifier, "password", hash), hash);
    }
  }

  @Test
  void declinesScryptBlockSizeTimesParallelismOf2Pow30() throws Exception {
    ScryptVerifier verifier =
        ScryptVerifier.builder().maxMemoryBytes(Long.MAX_VALUE).maxParallelism(1L << 32).build();
    String hash = SCRYPT.replace("ln=10,r=8,p=1", "ln=1,r=2147483648,p=2");
    assertFalse(can(verifier, hash));
    assertFalse(verify(verifier, "password", hash));
    assertFalse(can(verifier, SCRYPT.replace("ln=10,r=8,p=1", "ln=1,r=536870912,p=2")));
    // 128 * r * (2^30 + p + 1) overflows a long once r is large enough.
    assertFalse(can(verifier, SCRYPT.replace("ln=10,r=8,p=1", "ln=30,r=4294967295,p=1")));
  }

  @Test
  void declinesLenientScryptForms() {
    ScryptVerifier verifier = new ScryptVerifier();
    assertTrue(can(verifier, SCRYPT));
    for (String hash :
        List.of(
            SCRYPT + "$extra",
            SCRYPT.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,ln=10"),
            SCRYPT.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,junk"),
            SCRYPT.replace("ln=10", "ln=010"),
            SCRYPT.replace("TmFDbC1zYWx0LTE2Ynl0ZQ", "TmFDbC1zYWx0LTE2Ynl0ZQ=="),
            SCRYPT.replace("TmFDbC1zYWx0LTE2Ynl0ZQ", phcSalt(1100)))) {
      assertFalse(can(verifier, hash), hash);
    }
  }

  @Test
  void capsScryptMemoryAndParallelism() {
    ScryptVerifier verifier = new ScryptVerifier();
    assertTrue(can(verifier, SCRYPT.replace("ln=10", "ln=17")));
    assertFalse(can(verifier, SCRYPT.replace("ln=10", "ln=18")));
    assertFalse(can(verifier, SCRYPT.replace("ln=10,r=8,p=1", "ln=1,r=1048576,p=4")));
    assertFalse(can(verifier, SCRYPT.replace("ln=10,r=8,p=1", "ln=1,r=524289,p=1")));
    assertTrue(can(verifier, SCRYPT.replace("ln=10,r=8,p=1", "ln=1,r=524288,p=1")));
    assertTrue(can(verifier, SCRYPT.replace("p=1", "p=4")));
    assertFalse(can(verifier, SCRYPT.replace("p=1", "p=5")));
    assertFalse(can(ScryptVerifier.builder().maxMemoryBytes(1024 * 1024 - 1).build(), SCRYPT));
    assertFalse(
        can(ScryptVerifier.builder().maxParallelism(1).build(), SCRYPT.replace("p=1", "p=2")));
  }

  /** A failure inside Bouncy Castle reads as a mismatch, never an error. */
  @Test
  void readsAnEngineFailureAsAMismatch() throws Exception {
    // scrypt with r=1 needs N below 2^16 in Bouncy Castle; ln=16 makes it refuse.
    ScryptVerifier verifier = ScryptVerifier.builder().maxMemoryBytes(Long.MAX_VALUE).build();
    String hash = SCRYPT.replace("ln=10,r=8", "ln=16,r=1");
    assertTrue(can(verifier, hash));
    assertFalse(verify(verifier, "password", hash));
  }
}

package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class RecoveryCodesTest {
  /** conformance/vectors/recovery-codes.json. */
  @TestFactory
  Stream<DynamicTest> recoveryCodeVectors() {
    Map<String, Object> vector = Fixtures.vector("recovery-codes.json");
    assertEquals(vector.get("alphabet"), RecoveryCodes.ALPHABET);
    assertEquals(((Number) vector.get("normalized_length")).intValue(), RecoveryCodes.CODE_LENGTH);
    return Fixtures.cases("recovery-codes.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("input"),
                () -> {
                  String input = (String) c.get("input");
                  assertEquals(c.get("normalized"), RecoveryCodes.normalize(input));
                  assertEquals(c.get("hash"), RecoveryCodes.hash(Secret.of(input)));
                }));
  }

  @Test
  void generatesCodesInTheVectorFormat() {
    Pattern format = Pattern.compile((String) Fixtures.vector("recovery-codes.json").get("format"));
    GeneratedRecoveryCodes generated = RecoveryCodes.generate();
    assertEquals(RecoveryCodes.DEFAULT_COUNT, generated.codes().size());
    for (int i = 0; i < generated.codes().size(); i++) {
      Secret code = generated.codes().get(i);
      assertTrue(format.matcher(code.expose()).matches(), code.expose());
      assertEquals(RecoveryCodes.hash(code), generated.hashes().get(i));
    }
    assertEquals(0, RecoveryCodes.generate(0).codes().size());
    assertThrows(IllegalArgumentException.class, () -> RecoveryCodes.generate(-1));
    assertThrows(
        IllegalArgumentException.class,
        () -> new GeneratedRecoveryCodes(List.of(Secret.of("a")), List.of()));
  }

  @Test
  void verifiesAgainstTheStoredHashes() {
    GeneratedRecoveryCodes generated = RecoveryCodes.generate(3);
    Secret second = generated.codes().get(1);
    assertEquals(1, RecoveryCodes.verify(second, generated.hashes()));
    assertEquals(
        1,
        RecoveryCodes.verify(
            Secret.of(second.expose().toLowerCase(java.util.Locale.ROOT).replace("-", " ")),
            generated.hashes()));
    assertEquals(-1, RecoveryCodes.verify(Secret.of("0000-0000"), generated.hashes()));
    assertEquals(-1, RecoveryCodes.verify(second, List.of()));
  }
}

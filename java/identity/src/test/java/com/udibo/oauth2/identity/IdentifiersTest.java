package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class IdentifiersTest {
  /** conformance/vectors/text.json identifiers: the trimmed value and its kind. */
  @TestFactory
  Stream<DynamicTest> identifierVectors() {
    return Fixtures.cases("text.json", "identifiers").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  String input = (String) c.get("input");
                  assertEquals(c.get("value"), Identifiers.trim(input));
                  assertEquals(
                      ((String) c.get("kind")).toUpperCase(Locale.ROOT),
                      Identifiers.classify(input).name());
                }));
  }

  /** conformance/vectors/text.json emailFold. */
  @TestFactory
  Stream<DynamicTest> emailFoldVectors() {
    return Fixtures.cases("text.json", "emailFold").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () ->
                    assertEquals(c.get("output"), Identifiers.foldEmail((String) c.get("input")))));
  }

  @Test
  void classifiesEdges() {
    assertEquals(IdentifierKind.USERNAME, Identifiers.classify(""));
    assertEquals(IdentifierKind.USERNAME, Identifiers.classify("+"));
    assertEquals(IdentifierKind.USERNAME, Identifiers.classify("   "));
    assertEquals(IdentifierKind.USERNAME, Identifiers.classify("1234567+"));
    assertEquals(IdentifierKind.PHONE, Identifiers.classify("+1.555.010.0000"));
    assertEquals(IdentifierKind.EMAIL, Identifiers.classify(" @ "));
    assertEquals("", Identifiers.trim("\t\n\u000b\f\r     "));
    assertTrue(Identifiers.isTextWhitespace(0x2005));
    assertFalse(Identifiers.isTextWhitespace(0x200b));
    assertFalse(Identifiers.isTextWhitespace(0x1f600));
  }

  @Test
  void resolvesThroughTheLookupForTheKind() throws Exception {
    List<String> calls = new ArrayList<>();
    IdentifierResolver<String> resolver =
        IdentifierResolver.<String>builder()
            .email(e -> {
              calls.add("email:" + e);
              return "user-" + e;
            })
            .username(u -> {
              calls.add("username:" + u);
              return u.equals("bob") ? "user-bob" : null;
            })
            .build();
    assertEquals(Optional.of("user-a@b.co"), resolver.resolve("  a@b.co "));
    assertEquals(Optional.of("user-bob"), resolver.resolve("　bob"));
    assertEquals(Optional.empty(), resolver.resolve("nobody"));
    // No phone lookup: refused without calling anything.
    assertEquals(Optional.empty(), resolver.resolve("+1 555 010 0000"));
    assertEquals(List.of("email:a@b.co", "username:bob", "username:nobody"), calls);

    IdentifierResolver<String> phoneOnly =
        IdentifierResolver.<String>builder().phone(p -> "phone-" + p).build();
    assertEquals(Optional.of("phone-5550100000"), phoneOnly.resolve("5550100000"));
    assertEquals(Optional.empty(), phoneOnly.resolve("a@b.co"));
  }

  @Test
  void passesALookupFailureThrough() {
    IdentifierResolver<String> resolver =
        IdentifierResolver.<String>builder()
            .username(u -> {
              throw new IllegalStateException("store down");
            })
            .build();
    assertThrows(IllegalStateException.class, () -> resolver.resolve("bob"));
    assertThrows(
        NullPointerException.class, () -> IdentifierResolver.<String>builder().email(null));
  }
}

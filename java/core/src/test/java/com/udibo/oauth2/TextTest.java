package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class TextTest {
  /**
   * conformance/vectors/text.json formDecode and nonNegativeInteger. The identifiers and emailFold
   * sections are sign-in rules; the identity module replays them (#745).
   */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> textVectors() {
    Stream<DynamicTest> form =
        Fixtures.cases("text.json", "formDecode").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "formDecode: " + c.get("name"),
                    () -> {
                      List<List<String>> pairs = (List<List<String>>) c.get("pairs");
                      List<Map.Entry<String, String>> got = FormUrl.parse((String) c.get("body"));
                      assertEquals(
                          pairs, got.stream().map(e -> List.of(e.getKey(), e.getValue())).toList());
                    }));
    Stream<DynamicTest> integers =
        Fixtures.cases("text.json", "nonNegativeInteger").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "nonNegativeInteger: " + c.get("name"),
                    () -> {
                      Object value = c.get("value");
                      OptionalLong got = Text.parseNonNegativeInteger((String) c.get("input"));
                      assertEquals(
                          value == null
                              ? OptionalLong.empty()
                              : OptionalLong.of(((Number) value).longValue()),
                          got);
                    }));
    return Stream.concat(form, integers);
  }

  @Test
  void nonNegativeIntegerEdges() {
    assertEquals(OptionalLong.empty(), Text.parseNonNegativeInteger(""));
    assertEquals(OptionalLong.empty(), Text.parseNonNegativeInteger("99999999999999999999999"));
    assertEquals(OptionalLong.of(5), Text.parseNonNegativeInteger("0000000000000000000000005"));
  }

  @Test
  void formDecodeKeepsLoneSurrogatesAsReplacement() {
    assertEquals(List.of(Map.entry("a", "�")), FormUrl.parse("a=\ud800"));
    assertEquals(List.of(Map.entry("a", "%4")), FormUrl.parse("a=%4"));
    assertEquals(List.of(Map.entry("a", "%g1")), FormUrl.parse("a=%g1"));
  }

  @Test
  void strictComponentDecode() {
    assertEquals("a b", FormUrl.decodeStrict("a+b"));
    assertEquals("éx", FormUrl.decodeStrict("%c3%A9x"));
    assertNull(FormUrl.decodeStrict("%C3x"));
    assertNull(FormUrl.decodeStrict("%E2%82"));
    assertNull(FormUrl.decodeStrict("%ED%A0%80"));
    assertNull(FormUrl.decodeStrict("%"));
    assertNull(FormUrl.decodeStrict("%4"));
    assertNull(FormUrl.decodeStrict("%4g"));
  }

  @Test
  void encodeRefusesLoneSurrogates() {
    assertEquals("%F0%9F%98%80", FormUrl.encode("😀"));
    assertThrows(IllegalArgumentException.class, () -> FormUrl.encode("\ud800"));
    assertThrows(IllegalArgumentException.class, () -> FormUrl.encode("\udc00a"));
  }

  /** conformance/vectors/basic-auth.json. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> basicAuthVectors() {
    Stream<DynamicTest> parse =
        Fixtures.cases("basic-auth.json", "parse").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "parse: " + c.get("name"),
                    () -> {
                      String header = (String) c.get("header");
                      Map<String, String> want = (Map<String, String>) c.get("credentials");
                      Optional<BasicAuth> tried = BasicAuth.tryParse(header);
                      if (want == null) {
                        assertFalse(tried.isPresent());
                        OAuth2Exception e =
                            assertThrows(OAuth2Exception.class, () -> BasicAuth.parse(header));
                        assertEquals(ErrorCode.Standard.INVALID_CLIENT, e.code());
                        return;
                      }
                      BasicAuth got = BasicAuth.parse(header);
                      assertEquals(want.get("name"), got.name());
                      assertEquals(want.get("pass"), got.pass().expose());
                      assertEquals(got.name(), tried.orElseThrow().name());
                    }));
    Stream<DynamicTest> encode =
        Fixtures.cases("basic-auth.json", "encode").stream()
            .map(c ->
                DynamicTest.dynamicTest(
                    "encode: " + c.get("client_id"),
                    () -> {
                      String id = (String) c.get("client_id");
                      String secret = (String) c.get("client_secret");
                      assertEquals(c.get("header"), BasicAuth.encode(id, secret));
                      assertEquals(c.get("header"), BasicAuth.encode(id, Secret.of(secret)));
                      BasicAuth back = BasicAuth.parse((String) c.get("header"));
                      assertEquals(id, back.name());
                      assertTrue(back.pass().matches(secret));
                    }));
    return Stream.concat(parse, encode);
  }

  @Test
  void basicAuthRefusals() {
    assertThrows(OAuth2Exception.class, () -> BasicAuth.parse(null));
    assertThrows(OAuth2Exception.class, () -> BasicAuth.parse(""));
    assertEquals(Optional.empty(), BasicAuth.tryParse(null));
    assertEquals(Optional.empty(), BasicAuth.tryParse("Basic ===="));
    assertEquals(Optional.empty(), BasicAuth.tryParse("Basicx Y2xpZW50OnNlY3JldA=="));
    assertEquals(Optional.empty(), BasicAuth.tryParse("Basic Y2xp ZW50OnNlY3JldA=="));
    // The placeholder is never a presented secret.
    String placeholder = BasicAuth.encode("client", "[REDACTED]");
    assertEquals(Optional.empty(), BasicAuth.tryParse(placeholder));
    assertThrows(OAuth2Exception.class, () -> BasicAuth.parse(placeholder));
    assertThrows(IllegalArgumentException.class, () -> new BasicAuth("", Secret.of("x")));
    String printed = BasicAuth.parse("Basic Y2xpZW50OnNlY3JldA==").toString();
    assertFalse(printed.contains("secret"), printed);
  }
}

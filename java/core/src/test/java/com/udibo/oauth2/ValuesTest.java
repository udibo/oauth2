package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class ValuesTest {
  /** conformance/vectors/scope.json: parse, first-seen order and string form. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> scopeVectors() {
    return Fixtures.cases("scope.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  String input = (String) c.get("input");
                  List<String> tokens = (List<String>) c.get("tokens");
                  if (tokens == null) {
                    ScopeSyntaxException e =
                        assertThrows(ScopeSyntaxException.class, () -> Scope.parse(input));
                    assertEquals("invalid scope", e.getMessage());
                    return;
                  }
                  Scope scope = Scope.parse(input);
                  assertEquals(tokens, scope.tokens());
                  assertEquals(String.join(" ", tokens), scope.toString());
                  assertEquals(scope, Scope.of(tokens));
                  assertEquals(tokens.size(), scope.size());
                }));
  }

  @Test
  void scopeIsAnImmutableSet() {
    Scope a = Scope.parse("read write");
    Scope b = Scope.parse("write read");
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, Scope.parse("read"));
    assertNotEquals(a, (Object) "read write");
    assertTrue(a.contains("read"));
    assertFalse(a.contains("READ"));
    assertTrue(a.containsAll(Scope.parse("write")));
    assertTrue(a.containsAll(Scope.EMPTY));
    assertFalse(Scope.parse("repo").containsAll(Scope.parse("repo:read")));
    assertEquals("read write admin", a.union(Scope.parse("admin read")).toString());
    assertEquals("write", a.intersection(Scope.parse("write admin")).toString());
    assertEquals("read", a.difference(Scope.parse("write")).toString());
    assertSame(Scope.EMPTY, a.difference(a));
    assertEquals("read write", a.toString());
    assertThrows(UnsupportedOperationException.class, () -> a.tokens().add("x"));
    assertTrue(Scope.EMPTY.isEmpty());
    assertFalse(a.isEmpty());
    assertSame(Scope.EMPTY, Scope.parse(""));
    assertEquals(List.of("read", "write"), Stream.of(a).flatMap(s -> s.tokens().stream()).toList());
    int count = 0;
    for (String token : a) {
      assertTrue(a.contains(token));
      count++;
    }
    assertEquals(2, count);
  }

  @Test
  void scopeAbsentIsNotEmpty() {
    assertNull(Scope.parseNullable(null));
    assertSame(Scope.EMPTY, Scope.parseNullable(""));
  }

  @Test
  void scopeTokensAreChecked() {
    assertEquals("a b", Scope.of("a", "b", "a").toString());
    assertThrows(ScopeSyntaxException.class, () -> Scope.of("a b"));
    assertThrows(ScopeSyntaxException.class, () -> Scope.of(""));
    assertThrows(ScopeSyntaxException.class, () -> Scope.of("\""));
    assertFalse(Scope.isToken(null));
    assertFalse(Scope.isToken("\u007f"));
    assertFalse(Scope.isToken(" "));
    assertTrue(Scope.isToken("!"));
    assertTrue(Scope.isToken("~"));
    assertSame(Scope.EMPTY, Scope.of(List.of()));
  }

  /** conformance/vectors/grant-type.json: syntax, known values and exact comparison. */
  @TestFactory
  Stream<DynamicTest> grantTypeVectors() {
    return Fixtures.cases("grant-type.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  String value = (String) c.get("value");
                  boolean valid = (Boolean) c.get("valid");
                  boolean known = (Boolean) c.get("known");
                  assertEquals(valid, GrantType.isValid(value));
                  if (!valid) {
                    assertThrows(IllegalArgumentException.class, () -> GrantType.parse(value));
                    assertThrows(
                        IllegalArgumentException.class, () -> new GrantType.Extension(value));
                    return;
                  }
                  GrantType parsed = GrantType.parse(value);
                  assertEquals(value, parsed.value());
                  assertEquals(value, parsed.toString());
                  if (known) {
                    assertInstanceOf(GrantType.Standard.class, parsed);
                    assertThrows(
                        IllegalArgumentException.class, () -> new GrantType.Extension(value));
                  } else {
                    assertInstanceOf(GrantType.Extension.class, parsed);
                  }
                }));
  }

  @Test
  void grantTypeVectorsCoverEveryStandardValue() {
    List<String> known =
        Fixtures.cases("grant-type.json", "cases").stream()
            .filter(c -> (Boolean) c.get("known"))
            .map(c -> (String) c.get("value"))
            .toList();
    for (GrantType.Standard standard : GrantType.Standard.values()) {
      assertTrue(known.contains(standard.value()), standard.value());
    }
    assertEquals(GrantType.Standard.values().length, known.size());
  }

  @Test
  void tokenTypeHints() {
    assertEquals(Optional.of(TokenTypeHint.ACCESS_TOKEN), TokenTypeHint.fromWire("access_token"));
    assertEquals(Optional.of(TokenTypeHint.REFRESH_TOKEN), TokenTypeHint.fromWire("refresh_token"));
    assertEquals(Optional.empty(), TokenTypeHint.fromWire("Access_Token"));
    assertEquals(Optional.empty(), TokenTypeHint.fromWire("id_token"));
    assertEquals("refresh_token", TokenTypeHint.REFRESH_TOKEN.toString());
    assertEquals("access_token", TokenTypeHint.ACCESS_TOKEN.value());
  }

  @Test
  void presenceKeepsThreeStates() {
    Presence<Long> absent = Presence.absent();
    Presence<Long> none = Presence.ofNull();
    Presence<Long> value = Presence.of(300L);
    assertNotEquals(absent, none);
    assertNotEquals(none, value);
    assertEquals(Presence.of(300L), value);
    assertInstanceOf(Presence.Absent.class, absent.map(n -> n + 1));
    assertInstanceOf(Presence.Null.class, none.map(n -> n + 1));
    assertEquals(Presence.of(301L), value.map(n -> n + 1));
    assertThrows(NullPointerException.class, () -> new Presence.Value<Long>(null));
  }

  @Test
  void deviceAuthorizationDoesNotPrintUserOrDeviceCodes() {
    DeviceAuthorizationResponse response =
        new DeviceAuthorizationResponse(
            Secret.of("private-device-code"),
            Secret.of("private-user-code"),
            "https://issuer.example/verify",
            Secret.of("https://issuer.example/verify?code=private-user-code"),
            Instant.EPOCH,
            Duration.ofSeconds(5));
    assertFalse(response.toString().contains("private-user-code"));
    assertFalse(response.toString().contains("private-device-code"));
    assertTrue(response.userCode().matches("private-user-code"));
  }

  @Test
  void secretNeverPrintsItsValue() throws Exception {
    Secret secret = Secret.of("2YotnFZFEjr1zCsicMWpAA");
    record Holder(Secret token) {}
    for (String printed :
        List.of(
            secret.toString(),
            String.valueOf(secret),
            "token=" + secret,
            String.format("%s", secret),
            new Holder(secret).toString(),
            Map.of("token", secret).toString(),
            List.of(secret).toString(),
            Optional.of(secret).toString())) {
      assertFalse(printed.contains("2YotnFZFEjr1zCsicMWpAA"), printed);
      assertTrue(printed.contains(Secret.PLACEHOLDER), printed);
    }
    try (ObjectOutputStream out = new ObjectOutputStream(new ByteArrayOutputStream())) {
      assertThrows(NotSerializableException.class, () -> out.writeObject(secret));
    }
    assertEquals("2YotnFZFEjr1zCsicMWpAA", secret.expose());
  }

  @Test
  void secretRefusesThePlaceholder() {
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> Secret.of(Secret.PLACEHOLDER));
    assertTrue(e.getMessage().contains("expose()"));
    assertThrows(IllegalArgumentException.class, () -> Secret.ofNullable("[REDACTED]"));
    assertTrue(Secret.isPlaceholder("[REDACTED]"));
    assertFalse(Secret.isPlaceholder("[redacted]"));
    assertFalse(Secret.isPlaceholder(null));
    assertNull(Secret.ofNullable(null));
  }

  @Test
  void secretComparesByValueOnlyThroughMatches() {
    Secret a = Secret.of("s3cr3t");
    Secret b = Secret.of("s3cr3t");
    assertTrue(a.matches(b));
    assertTrue(a.matches("s3cr3t"));
    assertFalse(a.matches("s3cr3"));
    assertFalse(a.matches("s3cr3t!"));
    assertFalse(a.matches(Secret.of("S3cr3t")));
    assertTrue(Secret.of("é").matches("é"));
    assertNotEquals(a, b);
    assertTrue(Secret.same(null, null));
    assertFalse(Secret.same(a, null));
    assertFalse(Secret.same(null, b));
    assertTrue(Secret.same(a, b));
    assertTrue(Secret.of("").isEmpty());
    assertFalse(a.isEmpty());
  }
}

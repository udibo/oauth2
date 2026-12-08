package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class ResourceIndicatorTest {
  /** conformance/vectors/resource-indicator.json. */
  @TestFactory
  Stream<DynamicTest> resourceIndicatorVectors() {
    return Fixtures.cases("resource-indicator.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  String value = (String) c.get("value");
                  boolean valid = (Boolean) c.get("valid");
                  assertEquals(valid, ResourceIndicator.isValid(value));
                  if (valid) {
                    assertEquals(value, ResourceIndicator.parse(value));
                  } else {
                    OAuth2Exception e =
                        assertThrows(OAuth2Exception.class, () -> ResourceIndicator.parse(value));
                    assertEquals(ErrorCode.Standard.INVALID_TARGET, e.code());
                  }
                }));
  }

  @Test
  void ipv6FollowsTheWhatwgParser() {
    for (String ok :
        new String[] {
          "::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4", "abcd::EF01"
        }) {
      assertTrue(ResourceIndicator.isIpv6(ok), ok);
    }
    for (String bad :
        new String[] {
          "",
          ":",
          ":1",
          "1:",
          "1:2:3:4:5:6:7",
          "1:2:3:4:5:6:7:8:9",
          "1::2::3",
          "12345::",
          "::1.2.3",
          "::1.2.3.4.5",
          "::01.2.3.4",
          "::256.2.3.4",
          "::1.2.3.",
          "::.1.2.3",
          "1:2:3:4:5:6:7:1.2.3.4",
          "1:2:3:4:5:6:1.2.3.4:1",
          "::1.2.3.x",
          "g::"
        }) {
      assertFalse(ResourceIndicator.isIpv6(bad), bad);
    }
  }

  @Test
  void otherShapes() {
    assertFalse(ResourceIndicator.isValid(":x"));
    assertFalse(ResourceIndicator.isValid("1https://a"));
    assertFalse(ResourceIndicator.isValid("ht_tp://a"));
    assertTrue(ResourceIndicator.isValid("a+b.c-d:x"));
    assertFalse(ResourceIndicator.isValid("https://a/%"));
    assertFalse(ResourceIndicator.isValid("https://a/%4"));
    assertFalse(ResourceIndicator.isValid("https://[v1x]/"));
    assertFalse(ResourceIndicator.isValid("https://[v1.]/"));
    assertFalse(ResourceIndicator.isValid("https://[v1.a/b]/"));
    assertTrue(ResourceIndicator.isValid("https://[V1F.a:b]"));
    assertFalse(ResourceIndicator.isValid("https://[::1]x"));
    assertTrue(ResourceIndicator.isValid("https://[::1]:"));
  }
}

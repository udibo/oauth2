package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigDecimal;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** {@link IdentityRoutes#jsString} writes JSON values as JavaScript's {@code String()} does. */
class IdentityRoutesStringTest {
  @Test
  void writesValuesAsJavaScriptDoes() {
    assertEquals("null", IdentityRoutes.jsString(null));
    assertEquals("text", IdentityRoutes.jsString("text"));
    assertEquals("true", IdentityRoutes.jsString(true));
    assertEquals("12345", IdentityRoutes.jsString(12345L));
    assertEquals("1.5", IdentityRoutes.jsString(new BigDecimal("1.50")));
    assertEquals("404", IdentityRoutes.jsString(new BigDecimal("4.04E+2")));
    assertEquals("100000000000000000000", IdentityRoutes.jsString(new BigDecimal("1e20")));
    assertEquals("1e+21", IdentityRoutes.jsString(new BigDecimal("1e21")));
    assertEquals("1e-7", IdentityRoutes.jsString(new BigDecimal("1e-7")));
    assertEquals("a,,b,c", IdentityRoutes.jsString(List.of("a", Arrays.asList(null, "b"), "c")));
    assertEquals(",x", IdentityRoutes.jsString(Arrays.asList(null, "x")));
    assertEquals("[object Object]", IdentityRoutes.jsString(Map.of("length", 12L)));
  }
}

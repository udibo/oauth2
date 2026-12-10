package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;

/** Fuzzes scope parsing: a parsed scope prints to text that parses to the same scope. */
public final class ScopeFuzz {
  private ScopeFuzz() {}

  /**
   * One input.
   *
   * @param input the scope text, as UTF-8
   */
  public static void fuzzerTestOneInput(byte[] input) {
    Scope scope;
    try {
      scope = Scope.parse(new String(input, StandardCharsets.UTF_8));
    } catch (ScopeSyntaxException e) {
      return;
    }
    Fuzz.check(Scope.parse(scope.toString()).equals(scope), "a printed scope does not round-trip");
    Fuzz.check(scope.containsAll(scope.intersection(scope)), "a scope misses its own intersection");
  }
}

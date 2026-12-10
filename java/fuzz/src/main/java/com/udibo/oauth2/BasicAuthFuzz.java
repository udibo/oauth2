package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/** Fuzzes {@code Authorization: Basic} parsing: both parsers agree, and an encoded pair parses. */
public final class BasicAuthFuzz {
  private BasicAuthFuzz() {}

  /**
   * One input.
   *
   * @param input the header value, as UTF-8
   */
  public static void fuzzerTestOneInput(byte[] input) {
    String header = new String(input, StandardCharsets.UTF_8);
    BasicAuth parsed;
    try {
      parsed = BasicAuth.parse(header);
    } catch (OAuth2Exception e) {
      parsed = null;
    }
    Optional<BasicAuth> tried = BasicAuth.tryParse(header);
    Fuzz.check(tried.isPresent() == (parsed != null), "parse and tryParse disagree");
    if (parsed != null) {
      BasicAuth again = BasicAuth.parse(BasicAuth.encode(parsed.name(), parsed.pass()));
      Fuzz.check(again.name().equals(parsed.name()), "the name does not round-trip");
      Fuzz.check(
          again.pass().expose().equals(parsed.pass().expose()), "the password does not round-trip");
    }
  }
}

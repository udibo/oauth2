package com.udibo.oauth2.identity;

import java.nio.charset.StandardCharsets;

/** Fuzzes PHC string parsing. */
public final class PhcFuzz {
  private PhcFuzz() {}

  /**
   * One input.
   *
   * @param input the PHC string, as UTF-8
   */
  public static void fuzzerTestOneInput(byte[] input) {
    PhcHash.parse(new String(input, StandardCharsets.UTF_8));
  }
}

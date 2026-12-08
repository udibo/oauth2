package com.udibo.oauth2;

import java.util.OptionalLong;

/** Text and number rules from {@code spec/text.yaml} that the core module applies. */
final class Text {
  /** 2^53-1, the largest exact I-JSON integer. */
  static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;

  private Text() {}

  /**
   * Parses a non-negative integer parameter such as {@code max_age} (rule non-negative-integer):
   * ASCII digits only, leading zeros allowed, at most 2^53-1.
   */
  static OptionalLong parseNonNegativeInteger(String text) {
    if (text.isEmpty()) {
      return OptionalLong.empty();
    }
    long value = 0;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c < '0' || c > '9') {
        return OptionalLong.empty();
      }
      value = value * 10 + (c - '0');
      if (value > MAX_SAFE_INTEGER) {
        return OptionalLong.empty();
      }
    }
    return OptionalLong.of(value);
  }
}

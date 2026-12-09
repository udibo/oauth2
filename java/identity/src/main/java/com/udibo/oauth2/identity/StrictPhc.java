package com.udibo.oauth2.identity;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** The strict PHC shape the memory-hard verifiers accept, and their decimal fields. */
final class StrictPhc {
  private StrictPhc() {}

  /**
   * A decimal of 1 to 10 ASCII digits without a leading zero (but "0" itself), up to 2^32-1.
   *
   * @return the value, or -1
   */
  static long decimal(@Nullable String raw) {
    if (raw == null
        || raw.isEmpty()
        || raw.length() > 10
        || (raw.length() > 1 && raw.startsWith("0"))
        || !raw.chars().allMatch(c -> c >= '0' && c <= '9')) {
      return -1;
    }
    long value = Long.parseLong(raw);
    return value <= 0xffff_ffffL ? value : -1;
  }

  /**
   * Whether the string is {@code $id[$v=n]$k=v,...$salt$hash} with exactly the given keys once
   * each, decimal values, and unpadded salt and hash.
   */
  static boolean matches(String phc, List<String> keys) {
    List<String> fields = new java.util.ArrayList<>(List.of(phc.split("\\$", -1)));
    if (fields.size() == 6) {
      String version = fields.get(2);
      if (!version.startsWith("v=") || decimal(version.substring(2)) < 0) {
        return false;
      }
      fields.remove(2);
    }
    if (fields.size() != 5
        || !fields.get(0).isEmpty()
        || fields.get(3).indexOf('=') >= 0
        || fields.get(4).indexOf('=') >= 0) {
      return false;
    }
    Set<String> seen = new HashSet<>();
    for (String pair : fields.get(2).split(",", -1)) {
      int eq = pair.indexOf('=');
      if (eq < 0) {
        return false;
      }
      String key = pair.substring(0, eq);
      if (!keys.contains(key) || !seen.add(key) || decimal(pair.substring(eq + 1)) < 0) {
        return false;
      }
    }
    return seen.size() == keys.size();
  }
}

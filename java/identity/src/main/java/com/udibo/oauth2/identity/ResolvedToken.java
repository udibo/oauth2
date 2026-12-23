package com.udibo.oauth2.identity;

import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Who a valid token is for and what it carries.
 *
 * @param subject the token's subject
 * @param data the data bound at mint time, or {@code null}
 */
public record ResolvedToken(String subject, @Nullable Map<String, Object> data) {
  /**
   * Checks the subject and copies {@code data}.
   *
   * @param subject the token's subject
   * @param data the bound data, or {@code null}
   */
  public ResolvedToken {
    Objects.requireNonNull(subject, "subject");
    data = TokenFlowRecord.copy(data);
  }
}

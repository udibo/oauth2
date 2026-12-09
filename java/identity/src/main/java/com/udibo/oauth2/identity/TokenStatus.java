package com.udibo.oauth2.identity;

import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/** What {@link TokenFlowService#inspect} reports about a presented token. */
public sealed interface TokenStatus {
  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return {@code valid}, {@code invalid}, {@code expired} or {@code consumed}
   */
  String status();

  /**
   * A live token of the right purpose.
   *
   * @param subject the token's subject
   * @param data the data bound at mint time, or {@code null}
   */
  record Valid(String subject, @Nullable Map<String, Object> data) implements TokenStatus {
    /**
     * Checks the subject and copies {@code data}.
     *
     * @param subject the token's subject
     * @param data the bound data, or {@code null}
     */
    public Valid {
      Objects.requireNonNull(subject, "subject");
      data = TokenFlowRecord.copy(data);
    }

    @Override
    public String status() {
      return "valid";
    }
  }

  /** An unknown token, one for another purpose, or a placeholder. */
  record Invalid() implements TokenStatus {
    @Override
    public String status() {
      return "invalid";
    }
  }

  /** A known token past its expiry. */
  record Expired() implements TokenStatus {
    @Override
    public String status() {
      return "expired";
    }
  }

  /** A token already redeemed. */
  record Consumed() implements TokenStatus {
    @Override
    public String status() {
      return "consumed";
    }
  }
}

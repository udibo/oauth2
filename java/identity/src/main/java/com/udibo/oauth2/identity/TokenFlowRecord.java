package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A stored single-use token. It holds the token's SHA-256 hash, never the token.
 *
 * @param tokenHash lowercase hex SHA-256 of the token; the store's key
 * @param purpose what the token is for, such as {@link TokenPurpose#PASSWORD_RESET}
 * @param subject who it is for, usually a user id
 * @param data extra JSON-shaped data the flow binds to the token (no null values), or {@code null}
 * @param expiresAt when the token expires
 * @param consumedAt when it was redeemed, or {@code null} while pending
 * @param createdAt when it was minted
 */
public record TokenFlowRecord(
    String tokenHash,
    String purpose,
    String subject,
    @Nullable Map<String, Object> data,
    Instant expiresAt,
    @Nullable Instant consumedAt,
    Instant createdAt) {
  /**
   * Checks the fields and copies {@code data}.
   *
   * @param tokenHash the token's hash
   * @param purpose what the token is for
   * @param subject who it is for
   * @param data extra data, or {@code null}
   * @param expiresAt when the token expires
   * @param consumedAt when it was redeemed, or {@code null}
   * @param createdAt when it was minted
   */
  public TokenFlowRecord {
    Objects.requireNonNull(tokenHash, "tokenHash");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(createdAt, "createdAt");
    data = copy(data);
  }

  static @Nullable Map<String, Object> copy(@Nullable Map<String, Object> data) {
    if (data == null) {
      return null;
    }
    Map<String, Object> copied = new LinkedHashMap<>();
    data.forEach((key, value) ->
        copied.put(Objects.requireNonNull(key, "data key"), Objects.requireNonNull(value, key)));
    return Collections.unmodifiableMap(copied);
  }

  /**
   * This record, redeemed at a moment.
   *
   * @param consumedAt when it was redeemed
   * @return the copy
   */
  public TokenFlowRecord consumed(Instant consumedAt) {
    return new TokenFlowRecord(tokenHash, purpose, subject, data, expiresAt, consumedAt, createdAt);
  }
}

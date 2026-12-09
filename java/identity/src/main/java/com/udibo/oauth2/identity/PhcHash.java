package com.udibo.oauth2.identity;

import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import org.jspecify.annotations.Nullable;

/**
 * A parsed PHC or modular-crypt string, {@code $id[$v=n][$k=v,...][$salt[$hash]]}, for a {@link
 * LegacyPasswordVerifier} to read the hashes it stores. {@code toString()} never prints the salt or
 * hash.
 */
public final class PhcHash {
  private final String id;
  private final @Nullable Integer version;
  private final Map<String, String> params;
  private final byte @Nullable [] salt;
  private final byte @Nullable [] hash;

  private PhcHash(
      String id,
      @Nullable Integer version,
      Map<String, String> params,
      byte @Nullable [] salt,
      byte @Nullable [] hash) {
    this.id = id;
    this.version = version;
    this.params = Collections.unmodifiableMap(params);
    this.salt = salt;
    this.hash = hash;
  }

  /**
   * Parses a PHC string, decoding the salt and hash from standard base64 with optional padding.
   *
   * @param phc the stored string
   * @return the parts, or empty for a string that does not start with {@code $}, has an empty id, a
   *     {@code v=} field that is not a whole number, or a salt or hash that is not base64
   */
  public static Optional<PhcHash> parse(String phc) {
    if (!phc.startsWith("$")) {
      return Optional.empty();
    }
    String[] fields = phc.substring(1).split("\\$", -1);
    if (fields[0].isEmpty()) {
      return Optional.empty();
    }
    int index = 1;
    Integer version = null;
    if (index < fields.length && fields[index].startsWith("v=")) {
      String raw = fields[index].substring(2);
      if (raw.isEmpty() || raw.length() > 10 || !raw.chars().allMatch(c -> c >= '0' && c <= '9')) {
        return Optional.empty();
      }
      long value = Long.parseLong(raw);
      if (value > 0xffff_ffffL) {
        return Optional.empty();
      }
      version = (int) value;
      index++;
    }
    Map<String, String> params = new LinkedHashMap<>();
    if (index < fields.length && fields[index].indexOf('=') >= 0) {
      for (String pair : fields[index].split(",", -1)) {
        int eq = pair.indexOf('=');
        if (eq >= 0) {
          params.put(pair.substring(0, eq), pair.substring(eq + 1));
        }
      }
      index++;
    }
    byte[] salt = null;
    byte[] hash = null;
    try {
      if (index < fields.length && !fields[index].isEmpty()) {
        salt = decodeBase64(fields[index]);
      }
      index++;
      if (index < fields.length && !fields[index].isEmpty()) {
        hash = decodeBase64(fields[index]);
      }
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    return Optional.of(new PhcHash(fields[0], version, params, salt, hash));
  }

  /** Standard base64 with optional padding; URL-safe characters are refused. */
  static byte[] decodeBase64(String segment) {
    if (segment.indexOf('-') >= 0 || segment.indexOf('_') >= 0) {
      throw new IllegalArgumentException("not standard base64");
    }
    String padded = segment + "=".repeat((4 - segment.length() % 4) % 4);
    return Base64.getDecoder().decode(padded);
  }

  /**
   * The algorithm, such as {@code argon2id} or {@code pbkdf2-sha256}.
   *
   * @return the id
   */
  public String id() {
    return id;
  }

  /**
   * The {@code v=} field, such as Argon2's 19.
   *
   * @return the version, or empty when there is none
   */
  public OptionalInt version() {
    return version == null ? OptionalInt.empty() : OptionalInt.of(version);
  }

  /**
   * The comma-separated {@code k=v} field, in order.
   *
   * @return the parameters
   */
  public Map<String, String> params() {
    return params;
  }

  /**
   * The decoded salt.
   *
   * @return a copy of the salt, or empty when there is no salt segment
   */
  public Optional<byte[]> salt() {
    return Optional.ofNullable(salt).map(byte[]::clone);
  }

  /**
   * The decoded hash.
   *
   * @return a copy of the hash, or empty when there is no hash segment
   */
  public Optional<byte[]> hash() {
    return Optional.ofNullable(hash).map(byte[]::clone);
  }

  @Override
  public boolean equals(@Nullable Object other) {
    return other instanceof PhcHash that
        && id.equals(that.id)
        && Objects.equals(version, that.version)
        && params.equals(that.params)
        && Arrays.equals(salt, that.salt)
        && Arrays.equals(hash, that.hash);
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, version, params, Arrays.hashCode(salt), Arrays.hashCode(hash));
  }

  @Override
  public String toString() {
    return "PhcHash[id="
        + id
        + ", version="
        + version
        + ", params="
        + params
        + ", salt="
        + (salt == null ? "null" : com.udibo.oauth2.Secret.PLACEHOLDER)
        + ", hash="
        + (hash == null ? "null" : com.udibo.oauth2.Secret.PLACEHOLDER)
        + "]";
  }
}

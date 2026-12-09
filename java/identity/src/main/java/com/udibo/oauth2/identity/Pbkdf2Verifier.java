package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * The built-in {@link LegacyPasswordVerifier} for PBKDF2 hashes: Django's {@code
 * pbkdf2_<digest>$<iterations>$<salt>$<hash>} (the salt used as its UTF-8 text), passlib's {@code
 * $pbkdf2[-<digest>]$<rounds>$<salt>$<checksum>} (adapted base64 that writes {@code .} for {@code
 * +}) and PHC {@code $pbkdf2-<digest>$i=<n>$<salt>$<hash>}. The digest is SHA-1, SHA-256 or
 * SHA-512.
 *
 * <p>A hash is recognized only with a 16 to 64-byte checksum, a salt of at most 1024 bytes, an
 * encoded length of at most 2048 characters, and a cost of at most 2,000,000 iterations times
 * checksum blocks (a SHA-512 iteration counts twice).
 */
public final class Pbkdf2Verifier implements LegacyPasswordVerifier {
  static final int MIN_HASH_BYTES = 16;
  static final int MAX_HASH_BYTES = 64;
  static final int MAX_SALT_BYTES = 1024;
  static final int MAX_ENCODED_LENGTH = 2048;
  private static final long MAX_COST = 2_000_000;

  private final String id;

  /** A verifier with the id {@code pbkdf2}. */
  public Pbkdf2Verifier() {
    this("pbkdf2");
  }

  /**
   * A verifier with another id, reported on the {@code password.upgraded} event.
   *
   * @param id the id
   */
  public Pbkdf2Verifier(String id) {
    this.id = Objects.requireNonNull(id, "id");
  }

  @Override
  public String id() {
    return id;
  }

  @Override
  public boolean canVerify(Secret phc) {
    return parse(phc.expose()).isPresent();
  }

  @Override
  public boolean verify(Secret password, Secret phc) {
    Optional<Parsed> parsed = parse(phc.expose());
    if (parsed.isEmpty()) {
      return false;
    }
    Parsed p = parsed.get();
    byte[] key = Passwords.utf8(password.expose());
    try {
      byte[] derived = Passwords.pbkdf2(p.hmac, key, p.salt, p.iterations, p.expected.length);
      return MessageDigest.isEqual(derived, p.expected);
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  @Override
  public String toString() {
    return "Pbkdf2Verifier[id=" + id + "]";
  }

  private static final class Parsed {
    final String hmac;
    final int digestBytes;
    final int iterations;
    final byte[] salt;
    final byte[] expected;

    Parsed(String hmac, int digestBytes, int iterations, byte[] salt, byte[] expected) {
      this.hmac = hmac;
      this.digestBytes = digestBytes;
      this.iterations = iterations;
      this.salt = salt;
      this.expected = expected;
    }
  }

  private static Optional<Parsed> parse(String phc) {
    if (phc.length() > MAX_ENCODED_LENGTH) {
      return Optional.empty();
    }
    Parsed parsed;
    try {
      if (phc.startsWith("pbkdf2_")) {
        parsed = django(phc);
      } else if (isPasslib(phc)) {
        parsed = passlib(phc);
      } else if (phc.startsWith("$pbkdf2-")) {
        parsed = phcForm(phc);
      } else {
        parsed = null;
      }
    } catch (IllegalArgumentException e) {
      parsed = null;
    }
    if (parsed == null) {
      return Optional.empty();
    }
    int length = parsed.expected.length;
    if (length < MIN_HASH_BYTES || length > MAX_HASH_BYTES || parsed.salt.length > MAX_SALT_BYTES) {
      return Optional.empty();
    }
    long blocks = ((long) length + parsed.digestBytes - 1) / parsed.digestBytes;
    long perIteration = parsed.hmac.equals("HmacSHA512") ? 2 : 1;
    if ((long) parsed.iterations * blocks * perIteration > MAX_COST) {
      return Optional.empty();
    }
    return Optional.of(parsed);
  }

  private static @Nullable Parsed digest(String name, long iterations, byte[] salt, byte[] hash) {
    if (iterations < 1 || iterations > Integer.MAX_VALUE) {
      return null;
    }
    return switch (name) {
      case "sha1" -> new Parsed("HmacSHA1", 20, (int) iterations, salt, hash);
      case "sha256" -> new Parsed("HmacSHA256", 32, (int) iterations, salt, hash);
      case "sha512" -> new Parsed("HmacSHA512", 64, (int) iterations, salt, hash);
      default -> null;
    };
  }

  private static @Nullable Parsed django(String phc) {
    String[] parts = phc.split("\\$", -1);
    if (parts.length != 4) {
      return null;
    }
    long iterations = iterations(parts[1]);
    return digest(
        parts[0].substring("pbkdf2_".length()),
        iterations,
        parts[2].getBytes(StandardCharsets.UTF_8),
        PhcHash.decodeBase64(parts[3]));
  }

  private static boolean isPasslib(String phc) {
    if (!phc.startsWith("$pbkdf2$") && !phc.startsWith("$pbkdf2-")) {
      return false;
    }
    String[] fields = phc.split("\\$", -1);
    return fields.length > 2 && fields[2].indexOf('=') < 0;
  }

  private static @Nullable Parsed passlib(String phc) {
    String[] fields = phc.substring(1).split("\\$", -1);
    if (fields.length != 4) {
      return null;
    }
    String name;
    if (fields[0].equals("pbkdf2")) {
      name = "sha1";
    } else if (fields[0].startsWith("pbkdf2-")) {
      name = fields[0].substring("pbkdf2-".length());
    } else {
      return null;
    }
    String rounds = fields[1];
    if (rounds.isEmpty()
        || rounds.length() > 10
        || rounds.startsWith("0")
        || !rounds.chars().allMatch(c -> c >= '0' && c <= '9')) {
      return null;
    }
    byte[] salt = passlibBase64(fields[2]);
    byte[] checksum = passlibBase64(fields[3]);
    if (salt == null || checksum == null) {
      return null;
    }
    return digest(name, Long.parseLong(rounds), salt, checksum);
  }

  private static byte @Nullable [] passlibBase64(String segment) {
    if (segment.isEmpty()) {
      return null;
    }
    for (int i = 0; i < segment.length(); i++) {
      char c = segment.charAt(i);
      boolean ok =
          (c >= 'a' && c <= 'z')
              || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9')
              || c == '.'
              || c == '/';
      if (!ok) {
        return null;
      }
    }
    return PhcHash.decodeBase64(segment.replace('.', '+'));
  }

  private static @Nullable Parsed phcForm(String phc) {
    Optional<PhcHash> parsed = PhcHash.parse(phc);
    if (parsed.isEmpty()) {
      return null;
    }
    PhcHash p = parsed.get();
    Optional<byte[]> salt = p.salt();
    Optional<byte[]> hash = p.hash();
    if (salt.isEmpty() || hash.isEmpty()) {
      return null;
    }
    String raw = p.params().getOrDefault("i", p.params().get("rounds"));
    return digest(
        p.id().substring("pbkdf2-".length()),
        raw == null ? -1 : iterations(raw),
        salt.get(),
        hash.get());
  }

  /**
   * An iteration count read as JavaScript's {@code Number()} reads it: trimmed, empty as 0, {@code
   * 0x}/{@code 0o}/{@code 0b} prefixes, decimal with exponents. Anything that is not a whole number
   * from 1 to 2^32-1 answers -1.
   */
  static long iterations(String raw) {
    String value = Identifiers.trim(raw);
    BigDecimal number;
    try {
      number = jsNumber(value);
    } catch (NumberFormatException e) {
      return -1;
    }
    if (number == null) {
      return -1;
    }
    try {
      long whole = number.longValueExact();
      return whole >= 1 && whole <= 0xffff_ffffL ? whole : -1;
    } catch (ArithmeticException e) {
      return -1;
    }
  }

  private static @Nullable BigDecimal jsNumber(String value) {
    if (value.isEmpty()) {
      return BigDecimal.ZERO;
    }
    if (value.length() > 2 && value.charAt(0) == '0') {
      int radix =
          switch (value.charAt(1)) {
            case 'x', 'X' -> 16;
            case 'o', 'O' -> 8;
            case 'b', 'B' -> 2;
            default -> 0;
          };
      if (radix != 0) {
        String digits = value.substring(2);
        if (digits.startsWith("+") || digits.startsWith("-")) {
          return null;
        }
        return new BigDecimal(new BigInteger(digits, radix));
      }
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (!((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.' || c == 'e' || c == 'E')) {
        return null;
      }
    }
    // BigDecimal reads "1.", ".5" and "1e5" as JavaScript does; it refuses "e5", "." and "1e".
    return new BigDecimal(value).stripTrailingZeros();
  }
}

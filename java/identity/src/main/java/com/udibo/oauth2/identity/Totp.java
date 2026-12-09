package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * TOTP (RFC 6238 over RFC 4226 HOTP): generate a secret, build the {@code otpauth://} URI an
 * authenticator app scans, and verify submitted codes in constant time.
 *
 * <p>Verification answers the matched time step so the caller can enforce single use: persist the
 * last accepted step per user and refuse a code whose step is not greater. {@code MfaService} does
 * this through its store.
 */
public final class Totp {
  /** Steps of clock skew accepted on each side by default. */
  public static final int DEFAULT_WINDOWS = 1;

  private static final SecureRandom RANDOM = new SecureRandom();

  private Totp() {}

  /**
   * Decodes a base32 TOTP secret into key bytes. Tolerates lowercase, whitespace and missing {@code
   * =} padding.
   *
   * @param base32 the secret
   * @return the key bytes
   * @throws IllegalArgumentException when the value is not valid RFC 4648 base32
   */
  public static byte[] decodeSecret(String base32) {
    String normalized = normalize(base32);
    int pad = (8 - normalized.length() % 8) % 8;
    return Base32.decode(normalized + "=".repeat(pad));
  }

  /**
   * Generates a random 160-bit secret, the RFC 4226 recommended size.
   *
   * @return the secret, raw and as unpadded base32
   */
  public static GeneratedTotpSecret generateSecret() {
    byte[] secret = new byte[20];
    RANDOM.nextBytes(secret);
    return new GeneratedTotpSecret(secret, Secret.of(Base32.encode(secret).replace("=", "")));
  }

  /**
   * The {@code otpauth://totp/} URI with the default parameters.
   *
   * @param secret the base32 secret
   * @param issuer the service name the authenticator shows
   * @param accountName the account label, typically the email
   * @return the URI
   * @see #otpauthUri(Secret, String, String, TotpParams)
   */
  public static String otpauthUri(Secret secret, String issuer, String accountName) {
    return otpauthUri(secret, issuer, accountName, TotpParams.DEFAULTS);
  }

  /**
   * The {@code otpauth://totp/} provisioning URI an enrollment screen renders as a QR code, in the
   * Google Authenticator format: the issuer is both the label prefix ({@code Issuer:account}) and
   * the {@code issuer} parameter.
   *
   * @param secret the base32 secret
   * @param issuer the service name the authenticator shows
   * @param accountName the account label, typically the email
   * @param params digits, period and algorithm
   * @return the URI
   * @throws IllegalArgumentException when the secret has characters outside the base32 alphabet
   *     (after whitespace and {@code =} are stripped), so a corrupted value cannot inject
   *     parameters
   */
  public static String otpauthUri(
      Secret secret, String issuer, String accountName, TotpParams params) {
    Objects.requireNonNull(params, "params");
    String normalized = normalize(secret.expose());
    if (normalized.isEmpty() || !normalized.chars().allMatch(Totp::isBase32Char)) {
      throw new IllegalArgumentException("otpauth secret must be base32");
    }
    String label = encodeComponent(issuer) + ":" + encodeComponent(accountName);
    return "otpauth://totp/"
        + label
        + "?secret="
        + normalized
        + "&issuer="
        + encodeComponent(issuer)
        + "&algorithm="
        + params.algorithm().uriValue()
        + "&digits="
        + params.digits()
        + "&period="
        + params.periodSeconds();
  }

  /**
   * The code an authenticator shows at a moment, from a base32 secret. For tests and tooling;
   * verify through {@link #verify}.
   *
   * @param secret the base32 secret
   * @param time the moment, from the caller's clock
   * @param params digits, period and algorithm
   * @return the code
   * @throws IllegalArgumentException when the secret is not valid base32
   */
  public static String generateCode(Secret secret, Instant time, TotpParams params) {
    return generateCode(decodeSecret(secret.expose()), time, params);
  }

  /**
   * The code an authenticator shows at a moment, from key bytes.
   *
   * @param key the key bytes
   * @param time the moment, from the caller's clock
   * @param params digits, period and algorithm
   * @return the code
   */
  public static String generateCode(byte[] key, Instant time, TotpParams params) {
    Mac mac = mac(key, params.algorithm());
    return hotp(mac, step(time, params.periodSeconds()), params.digits());
  }

  /**
   * Verifies a code from a base32 secret with the default parameters and window.
   *
   * @param secret the base32 secret
   * @param code the submitted code; whitespace is ignored
   * @param time the moment, from the caller's clock
   * @return the outcome
   * @throws IllegalArgumentException when the secret is not valid base32
   */
  public static TotpVerification verify(Secret secret, Secret code, Instant time) {
    return verify(decodeSecret(secret.expose()), code, time, DEFAULT_WINDOWS, TotpParams.DEFAULTS);
  }

  /**
   * Verifies a code from a base32 secret.
   *
   * @param secret the base32 secret
   * @param code the submitted code; whitespace is ignored
   * @param time the moment, from the caller's clock
   * @param windows steps of clock skew accepted on each side; not negative
   * @param params digits, period and algorithm
   * @return the outcome
   * @throws IllegalArgumentException when the secret is not valid base32 or {@code windows} is
   *     negative
   */
  public static TotpVerification verify(
      Secret secret, Secret code, Instant time, int windows, TotpParams params) {
    return verify(decodeSecret(secret.expose()), code, time, windows, params);
  }

  /**
   * Verifies a submitted code against key bytes, accepting {@code windows} steps of skew on each
   * side. Every candidate step is compared in constant time, even after a match, and when adjacent
   * steps give the same code the newest step wins, so the replay guard never refuses a fresh code
   * over a stale tie.
   *
   * <p>Replay protection is the caller's half: store the last accepted step and refuse a code whose
   * {@link TotpVerification#matchedStep()} is not greater.
   *
   * @param key the key bytes
   * @param code the submitted code; whitespace is ignored
   * @param time the moment, from the caller's clock
   * @param windows steps of clock skew accepted on each side; not negative
   * @param params digits, period and algorithm
   * @return the outcome
   * @throws IllegalArgumentException when {@code windows} is negative
   */
  public static TotpVerification verify(
      byte[] key, Secret code, Instant time, int windows, TotpParams params) {
    if (windows < 0) {
      throw new IllegalArgumentException("totp windows must be a non-negative integer");
    }
    String submitted = stripWhitespace(code.expose());
    if (submitted.length() != params.digits()
        || submitted.isEmpty()
        || !submitted.chars().allMatch(c -> c >= '0' && c <= '9')) {
      return TotpVerification.invalid();
    }
    Mac mac = mac(key, params.algorithm());
    long step = step(time, params.periodSeconds());
    List<Long> candidates = new ArrayList<>();
    for (long offset = -windows; offset <= windows; offset++) {
      if (step + offset >= 0) {
        candidates.add(step + offset);
      }
    }
    int index = -1;
    for (int i = 0; i < candidates.size(); i++) {
      String expected = hotp(mac, candidates.get(i), params.digits());
      if (Crypto.timingSafeEqual(expected, submitted)) {
        index = i;
      }
    }
    return index < 0 ? TotpVerification.invalid() : TotpVerification.matched(candidates.get(index));
  }

  private static long step(Instant time, int periodSeconds) {
    return Math.floorDiv(time.toEpochMilli(), 1000L * periodSeconds);
  }

  private static Mac mac(byte[] key, TotpAlgorithm algorithm) {
    if (key.length == 0) {
      throw new IllegalArgumentException("totp key must not be empty");
    }
    try {
      Mac mac = Mac.getInstance(algorithm.macName());
      mac.init(new SecretKeySpec(key, algorithm.macName()));
      return mac;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("every Java platform has " + algorithm.macName(), e);
    }
  }

  private static String hotp(Mac mac, long counter, int digits) {
    byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
    int offset = hash[hash.length - 1] & 0x0f;
    long binary =
        ((hash[offset] & 0x7fL) << 24)
            | ((hash[offset + 1] & 0xffL) << 16)
            | ((hash[offset + 2] & 0xffL) << 8)
            | (hash[offset + 3] & 0xffL);
    long value = digits >= 10 ? binary : binary % pow10(digits);
    String text = Long.toString(value);
    return "0".repeat(Math.max(0, digits - text.length())) + text;
  }

  private static long pow10(int digits) {
    long result = 1;
    for (int i = 0; i < digits; i++) {
      result *= 10;
    }
    return result;
  }

  private static String normalize(String base32) {
    StringBuilder out = new StringBuilder(base32.length());
    base32
        .toUpperCase(Locale.ROOT)
        .codePoints()
        .filter(cp -> cp != '=' && !Identifiers.isTextWhitespace(cp))
        .forEach(out::appendCodePoint);
    return out.toString();
  }

  private static String stripWhitespace(String code) {
    StringBuilder out = new StringBuilder(code.length());
    code.codePoints().filter(cp -> !Identifiers.isTextWhitespace(cp)).forEach(out::appendCodePoint);
    return out.toString();
  }

  private static boolean isBase32Char(int c) {
    return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7');
  }

  /** Percent-encodes as JavaScript's {@code encodeURIComponent}. */
  static String encodeComponent(String value) {
    StringBuilder out = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if ((c >= 'A' && c <= 'Z')
          || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9')
          || "-_.!~*'()".indexOf(c) >= 0) {
        out.append(c);
        continue;
      }
      int cp;
      if (Character.isHighSurrogate(c)
          && i + 1 < value.length()
          && Character.isLowSurrogate(value.charAt(i + 1))) {
        cp = Character.toCodePoint(c, value.charAt(++i));
      } else if (Character.isSurrogate(c)) {
        throw new IllegalArgumentException("URI malformed: lone surrogate");
      } else {
        cp = c;
      }
      for (byte b : new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8)) {
        out.append('%').append(String.format(Locale.ROOT, "%02X", b & 0xff));
      }
    }
    return out.toString();
  }
}

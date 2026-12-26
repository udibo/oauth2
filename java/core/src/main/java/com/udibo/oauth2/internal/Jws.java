package com.udibo.oauth2.internal;

import com.udibo.oauth2.Expiry;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.crypto.Crypto;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** Compact JWS (RFC 7515) signing and verification for the library's allow-listed algorithms. */
public final class Jws {
  /** Shared id_token_clock_tolerance in spec/defaults.yaml. */
  public static final Duration ID_TOKEN_CLOCK_TOLERANCE = Duration.ofMinutes(2);

  /** The algorithms this layer signs and verifies. */
  public static final Set<String> ALGORITHMS =
      Set.of("ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

  /** Guidance for operations that need an ML-DSA provider. */
  public static final String ML_DSA_GUIDANCE =
      "Use a JDK that provides ML-DSA, such as JDK 24 or later or a JDK 21 build with ML-DSA support.";

  private Jws() {}

  /**
   * Whether this JDK can verify {@code alg}: ML-DSA requires provider support.
   *
   * @param alg one of {@link #ALGORITHMS}
   * @return whether the platform has it
   */
  public static boolean isAvailable(String alg) {
    return !MlDsa.PARAMS.containsKey(alg) || MlDsa.isAvailable();
  }

  /**
   * A verified token's protected header and payload.
   *
   * @param header the protected header
   * @param payload the claims
   */
  public record Verified(
      Map<String, @Nullable Object> header, Map<String, @Nullable Object> payload) {}

  /**
   * Signs a header and payload, serialized in their iteration order.
   *
   * @param header the protected header; its {@code alg} must be the key's algorithm
   * @param payload the claims
   * @param key a private key from {@link Jwk#importPrivate(Map)}
   * @return the compact JWS
   * @throws IllegalArgumentException when the header's {@code alg} is not the key's
   */
  public static String sign(
      Map<String, ? extends @Nullable Object> header,
      Map<String, ? extends @Nullable Object> payload,
      Jwk.JwsKey key) {
    if (!key.alg().equals(header.get("alg")) || !(key.key() instanceof PrivateKey privateKey)) {
      throw new IllegalArgumentException("the header alg must be the signing key's algorithm");
    }
    String input =
        Crypto.base64urlEncode(Json.write(header).getBytes(StandardCharsets.UTF_8))
            + "."
            + Crypto.base64urlEncode(Json.write(payload).getBytes(StandardCharsets.UTF_8));
    try {
      Signature signature = Signature.getInstance(javaAlgorithm(key.alg()));
      signature.initSign(privateKey);
      signature.update(input.getBytes(StandardCharsets.US_ASCII));
      return input + "." + Crypto.base64urlEncode(signature.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("signing failed", e);
    }
  }

  /**
   * Verifies a compact JWS: three canonical base64url segments, JSON object header and payload, no
   * {@code crit} header, a header {@code alg} equal to the key's, a valid signature, and a numeric
   * {@code exp} (when present) after {@code now}.
   *
   * @param token the compact JWS
   * @param key a public key from {@link Jwk#importPublic(Map)}
   * @param now the current time
   * @param skew the clock skew allowed on {@code exp}
   * @return the header and payload, or empty when any check fails
   */
  public static Optional<Verified> verify(
      String token, Jwk.JwsKey key, Instant now, Duration skew) {
    Optional<Verified> verified = verifySignature(token, key);
    if (verified.isEmpty()) {
      return verified;
    }
    Map<String, @Nullable Object> payload = verified.get().payload();
    Object expValue = payload.get("exp");
    Presence<Object> exp;
    if (expValue != null) {
      exp = Presence.of(expValue);
    } else if (payload.containsKey("exp")) {
      exp = Presence.ofNull();
    } else {
      exp = Presence.absent();
    }
    return Expiry.isJwtExpired(exp, false, now, skew) ? Optional.empty() : verified;
  }

  /**
   * Verifies a compact JWS as {@link #verify} does, without looking at {@code exp}.
   *
   * @param token the compact JWS
   * @param key a public key from {@link Jwk#importPublic(Map)}
   * @return the header and payload, or empty when any check fails
   */
  public static Optional<Verified> verifySignature(String token, Jwk.JwsKey key) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 3 || !(key.key() instanceof PublicKey publicKey)) {
      return Optional.empty();
    }
    try {
      Map<String, @Nullable Object> header = Json.parseObject(Base64Url.decodeStrict(parts[0]));
      byte[] signatureBytes = Base64Url.decodeStrict(parts[2]);
      if (!key.alg().equals(header.get("alg")) || header.containsKey("crit")) {
        return Optional.empty();
      }
      int expected =
          key.alg().equals("ES256")
              ? 64
              : MlDsa.PARAMS.containsKey(key.alg())
                  ? MlDsa.params(key.alg()).signatureBytes()
                  : signatureBytes.length;
      if (signatureBytes.length != expected) {
        return Optional.empty();
      }
      Signature signature = Signature.getInstance(javaAlgorithm(key.alg()));
      signature.initVerify(publicKey);
      signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
      if (!signature.verify(signatureBytes)) {
        return Optional.empty();
      }
      Map<String, @Nullable Object> payload = Json.parseObject(Base64Url.decodeStrict(parts[1]));
      return Optional.of(new Verified(header, payload));
    } catch (IllegalArgumentException | GeneralSecurityException e) {
      return Optional.empty();
    }
  }

  private static String javaAlgorithm(String alg) {
    return switch (alg) {
      case "ES256" -> "SHA256withECDSAinP1363Format";
      case "RS256" -> "SHA256withRSA";
      case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" -> "ML-DSA";
      default -> throw new IllegalArgumentException("unsupported JWS algorithm");
    };
  }
}

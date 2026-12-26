package com.udibo.oauth2;

import java.util.Optional;

/**
 * A JWS algorithm a {@link SigningKey} signs with: {@link #ES256} (ECDSA P-256, the default),
 * {@link #RS256} (RSASSA-PKCS1-v1_5 with SHA-256, at least 2048-bit), or ML-DSA-44, ML-DSA-65 and
 * ML-DSA-87 (FIPS 204, registered for JOSE by RFC 9964, as {@code AKP} keys). For ML-DSA, use JDK
 * 24 or later or a JDK 21 build with ML-DSA support. ML-DSA-44 makes the smallest post-quantum
 * tokens. Its 2,420-byte signature still makes an ID token about 3.8 KB.
 */
public enum SigningAlgorithm {
  /** ECDSA over P-256 with SHA-256. */
  ES256("ES256", "EC"),
  /** RSASSA-PKCS1-v1_5 with SHA-256, with a modulus of at least 2048 bits. */
  RS256("RS256", "RSA"),
  /** ML-DSA-44 (FIPS 204). */
  ML_DSA_44("ML-DSA-44", "AKP"),
  /** ML-DSA-65 (FIPS 204). */
  ML_DSA_65("ML-DSA-65", "AKP"),
  /** ML-DSA-87 (FIPS 204). */
  ML_DSA_87("ML-DSA-87", "AKP");

  private final String value;
  private final String keyType;

  SigningAlgorithm(String value, String keyType) {
    this.value = value;
    this.keyType = keyType;
  }

  /**
   * The algorithm's JOSE name, such as {@code ES256} or {@code ML-DSA-44}.
   *
   * @return the name
   */
  public String value() {
    return value;
  }

  /**
   * The JWK {@code kty} of this algorithm's keys: {@code EC}, {@code RSA} or {@code AKP}.
   *
   * @return the key type
   */
  public String keyType() {
    return keyType;
  }

  /**
   * The algorithm with this JOSE name.
   *
   * @param value the name, such as {@code RS256}
   * @return the algorithm, or empty when the library does not sign with it
   */
  public static Optional<SigningAlgorithm> fromValue(String value) {
    for (SigningAlgorithm alg : values()) {
      if (alg.value.equals(value)) {
        return Optional.of(alg);
      }
    }
    return Optional.empty();
  }

  @Override
  public String toString() {
    return value;
  }
}

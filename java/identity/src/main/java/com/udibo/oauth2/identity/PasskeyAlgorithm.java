package com.udibo.oauth2.identity;

import java.util.List;
import java.util.Optional;

/** A signature algorithm a passkey may use, by its COSE name. */
public enum PasskeyAlgorithm {
  /** ML-DSA-44 (FIPS 204), post-quantum. Requires ML-DSA provider support. */
  ML_DSA_44("ML-DSA-44", -48),
  /** ML-DSA-65 (FIPS 204), post-quantum. Requires ML-DSA provider support. */
  ML_DSA_65("ML-DSA-65", -49),
  /** ML-DSA-87 (FIPS 204), post-quantum. Requires ML-DSA provider support. */
  ML_DSA_87("ML-DSA-87", -50),
  /** Ed25519. */
  EDDSA("EdDSA", -8),
  /** ECDSA on P-256 with SHA-256. */
  ES256("ES256", -7),
  /** RSASSA-PKCS1-v1_5 with SHA-256. */
  RS256("RS256", -257);

  /** The algorithms new passkeys may use unless configured otherwise: EdDSA, ES256, RS256. */
  public static final List<PasskeyAlgorithm> DEFAULTS = List.of(EDDSA, ES256, RS256);

  private final String value;
  private final long coseId;

  PasskeyAlgorithm(String value, long coseId) {
    this.value = value;
    this.coseId = coseId;
  }

  /**
   * The COSE name, such as {@code ES256} or {@code ML-DSA-44}.
   *
   * @return the name
   */
  public String value() {
    return value;
  }

  /**
   * The COSE algorithm id.
   *
   * @return the id, such as -7 for ES256
   */
  public long coseId() {
    return coseId;
  }

  /**
   * The algorithm with this COSE id.
   *
   * @param id the COSE algorithm id
   * @return the algorithm, or empty for one passkeys do not use
   */
  public static Optional<PasskeyAlgorithm> fromCoseId(long id) {
    for (PasskeyAlgorithm algorithm : values()) {
      if (algorithm.coseId == id) {
        return Optional.of(algorithm);
      }
    }
    return Optional.empty();
  }
}

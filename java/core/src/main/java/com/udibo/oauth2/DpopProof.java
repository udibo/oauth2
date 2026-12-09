package com.udibo.oauth2;

import java.util.Map;

/**
 * A verified DPoP proof's key.
 *
 * @param thumbprint the key's RFC 7638 SHA-256 thumbprint, the {@code jkt} a bound token names
 * @param publicJwk the proof's public key members, unmodifiable
 */
public record DpopProof(String thumbprint, Map<String, Object> publicJwk) {
  /** Copies the key. */
  public DpopProof {
    publicJwk = Map.copyOf(publicJwk);
  }
}

package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Objects;

/**
 * A freshly generated TOTP secret. Store it encrypted at rest: it is a symmetric key, and anyone
 * who reads it can mint valid codes.
 */
public final class GeneratedTotpSecret {
  private final Secret base32;

  GeneratedTotpSecret(Secret base32) {
    this.base32 = Objects.requireNonNull(base32, "base32");
  }

  /**
   * The raw 20-byte (160-bit) key.
   *
   * @return a copy of the key bytes
   */
  public byte[] exposeBytes() {
    return Totp.decodeSecret(base32.expose());
  }

  /**
   * The key as unpadded RFC 4648 base32: the form authenticator apps accept for manual entry and
   * the {@code otpauth://} URI carries.
   *
   * @return the base32 secret
   */
  public Secret base32() {
    return base32;
  }

  @Override
  public String toString() {
    return "GeneratedTotpSecret[" + Secret.PLACEHOLDER + "]";
  }
}

package com.udibo.oauth2.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Sealed values: AES-256-GCM with a random 12-byte IV, written as base64url without padding of the
 * IV followed by the ciphertext and 16-byte tag ({@code conformance/vectors/seal.json}).
 *
 * {@snippet :
 * String sealed = Seal.seal(key, plaintext);
 * Optional<byte[]> opened = Seal.unseal(key, sealed);
 * }
 */
public final class Seal {
  private static final int IV_LENGTH = 12;
  private static final int TAG_BITS = 128;
  private static final SecureRandom RANDOM = new SecureRandom();

  private Seal() {}

  /**
   * Seals bytes.
   *
   * @param key the key
   * @param plaintext the bytes to seal
   * @return the sealed value
   */
  public static String seal(SealKey key, byte[] plaintext) {
    byte[] iv = new byte[IV_LENGTH];
    RANDOM.nextBytes(iv);
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, iv));
      byte[] ciphertext = cipher.doFinal(plaintext);
      byte[] packed = Arrays.copyOf(iv, IV_LENGTH + ciphertext.length);
      System.arraycopy(ciphertext, 0, packed, IV_LENGTH, ciphertext.length);
      return Crypto.base64urlEncode(packed);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("every Java platform has AES-GCM", e);
    }
  }

  /**
   * Opens a sealed value.
   *
   * @param key the key it was sealed with
   * @param sealed the sealed value
   * @return the plaintext, or empty when the value is malformed, was sealed under another key, or
   *     was changed
   */
  public static Optional<byte[]> unseal(SealKey key, String sealed) {
    byte[] bytes;
    try {
      bytes = Crypto.base64urlDecode(sealed);
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    if (bytes.length <= IV_LENGTH) {
      return Optional.empty();
    }
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          Cipher.DECRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, bytes, 0, IV_LENGTH));
      return Optional.of(cipher.doFinal(bytes, IV_LENGTH, bytes.length - IV_LENGTH));
    } catch (GeneralSecurityException e) {
      return Optional.empty();
    }
  }
}

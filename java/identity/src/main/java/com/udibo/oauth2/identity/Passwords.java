package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * PBKDF2-SHA-256 password hashing: the primitives {@link PasswordIdentityService} builds on, for
 * applications that store the work factor themselves.
 */
public final class Passwords {
  /**
   * The PBKDF2-SHA-256 iteration count new credentials are minted at, matching current OWASP
   * guidance.
   */
  public static final int DEFAULT_PBKDF2_ITERATIONS = 600_000;

  /** The iteration count a {@link PasswordCredential} with no params was hashed at. */
  public static final int LEGACY_PBKDF2_ITERATIONS = 100_000;

  /** The algorithm identifier {@link PasswordIdentityService} records and accepts. */
  public static final String PBKDF2_SHA256 = "pbkdf2-sha256";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final byte[] REPLACEMENT = {(byte) 0xef, (byte) 0xbf, (byte) 0xbd};

  private Passwords() {}

  /**
   * A random 16-byte salt, hex-encoded.
   *
   * @return 32 lowercase hex characters
   */
  public static String generateSalt() {
    return generateSalt(16);
  }

  /**
   * A random salt, hex-encoded.
   *
   * @param length the number of random bytes
   * @return {@code 2 * length} lowercase hex characters
   */
  public static String generateSalt(int length) {
    byte[] salt = new byte[length];
    RANDOM.nextBytes(salt);
    return HexFormat.of().formatHex(salt);
  }

  /**
   * Hashes a password with PBKDF2-SHA-256. The password and salt are used as UTF-8 bytes (the salt
   * is not hex-decoded); a lone surrogate encodes as U+FFFD, as the WHATWG encoder writes it.
   *
   * @param password the password
   * @param salt the salt, from {@link #generateSalt()}
   * @param iterations the iteration count
   * @return the 32-byte digest in lowercase hex
   */
  public static Secret hashPassword(Secret password, String salt, int iterations) {
    byte[] key = utf8(password.expose());
    try {
      return Secret.of(
          HexFormat.of().formatHex(pbkdf2("HmacSHA256", key, utf8(salt), iterations, 32)));
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  /**
   * Whether a password reproduces a stored digest, compared in constant time.
   *
   * @param password the password presented
   * @param salt the salt the digest used
   * @param hash the stored hex digest
   * @param iterations the iteration count the digest used
   * @return whether it matches
   */
  public static boolean verifyPassword(Secret password, String salt, Secret hash, int iterations) {
    if (iterations < 1) {
      return false;
    }
    Secret computed = hashPassword(password, salt, iterations);
    // Both are fixed-width hex digests, so the length carries no secret.
    return MessageDigest.isEqual(utf8(computed.expose()), utf8(hash.expose()));
  }

  /**
   * PBKDF2 (RFC 8018) over raw bytes with a JCA HMAC.
   *
   * @param hmac the JCA MAC name, such as {@code HmacSHA256}
   * @param password the password bytes
   * @param salt the salt bytes
   * @param iterations the iteration count, at least 1
   * @param length the derived key length in bytes
   * @return the derived key
   */
  static byte[] pbkdf2(String hmac, byte[] password, byte[] salt, int iterations, int length) {
    if (iterations < 1) {
      throw new IllegalArgumentException("iterations must be at least 1");
    }
    try {
      Mac mac = Mac.getInstance(hmac);
      // An empty password is a valid HMAC key; SecretKeySpec refuses empty arrays.
      mac.init(
          new SecretKeySpec(password.length == 0 ? new byte[1] : password, hmac) {
            private static final long serialVersionUID = 1L;

            @Override
            public byte[] getEncoded() {
              return password.clone();
            }
          });
      int hLen = mac.getMacLength();
      byte[] out = new byte[length];
      byte[] u = new byte[hLen];
      byte[] t = new byte[hLen];
      for (int block = 1, offset = 0; offset < length; block++, offset += hLen) {
        mac.update(salt);
        mac.update(ByteBuffer.allocate(4).putInt(block).array());
        mac.doFinal(u, 0);
        System.arraycopy(u, 0, t, 0, hLen);
        for (int i = 1; i < iterations; i++) {
          mac.update(u);
          mac.doFinal(u, 0);
          for (int j = 0; j < hLen; j++) {
            t[j] ^= u[j];
          }
        }
        System.arraycopy(t, 0, out, offset, Math.min(hLen, length - offset));
      }
      return out;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(hmac + " is not available", e);
    }
  }

  /** UTF-8 bytes, with each lone surrogate written as U+FFFD. */
  static byte[] utf8(String text) {
    CharsetEncoder encoder =
        StandardCharsets.UTF_8
            .newEncoder()
            .onMalformedInput(CodingErrorAction.REPLACE)
            .onUnmappableCharacter(CodingErrorAction.REPLACE)
            .replaceWith(REPLACEMENT);
    try {
      ByteBuffer buffer = encoder.encode(CharBuffer.wrap(text));
      byte[] bytes = new byte[buffer.remaining()];
      buffer.get(bytes);
      return bytes;
    } catch (CharacterCodingException e) {
      throw new IllegalStateException(e);
    }
  }
}

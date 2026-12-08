package com.udibo.oauth2.crypto;

import com.udibo.oauth2.Secret;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * An AES-256-GCM key for {@link Seal}, derived with HKDF-SHA-256 (RFC 5869) from a secret and an
 * info label: empty salt, the label as UTF-8, 32 bytes of output.
 *
 * <p>Use a different label for each purpose, so a value sealed for one cannot be opened as another.
 * {@link #toString()} never shows key material.
 *
 * {@snippet :
 * SealKey key = SealKey.derive(Secret.of(System.getenv("SESSION_SECRET")), "myapp:session:v1");
 * String sealed = Seal.seal(key, "hello".getBytes(StandardCharsets.UTF_8));
 * }
 */
public final class SealKey {
  private final SecretKeySpec key;

  private SealKey(SecretKeySpec key) {
    this.key = key;
  }

  /**
   * Derives a key from a secret's UTF-8 bytes.
   *
   * @param secret the secret
   * @param info the purpose label
   * @return the key
   * @throws IllegalArgumentException when the secret is empty
   */
  public static SealKey derive(Secret secret, String info) {
    return derive(secret.expose().getBytes(StandardCharsets.UTF_8), info);
  }

  /**
   * Derives a key from secret bytes.
   *
   * @param secret the secret bytes
   * @param info the purpose label
   * @return the key
   * @throws IllegalArgumentException when the secret is empty
   */
  public static SealKey derive(byte[] secret, String info) {
    if (secret.length == 0) {
      throw new IllegalArgumentException("a seal key needs a non-empty secret");
    }
    try {
      Mac extract = Mac.getInstance("HmacSHA256");
      extract.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
      byte[] prk = extract.doFinal(secret);
      Mac expand = Mac.getInstance("HmacSHA256");
      expand.init(new SecretKeySpec(prk, "HmacSHA256"));
      expand.update(info.getBytes(StandardCharsets.UTF_8));
      expand.update((byte) 1);
      byte[] okm = expand.doFinal();
      SecretKeySpec key = new SecretKeySpec(okm, "AES");
      Arrays.fill(prk, (byte) 0);
      Arrays.fill(okm, (byte) 0);
      return new SealKey(key);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("every Java platform has HmacSHA256", e);
    }
  }

  SecretKeySpec key() {
    return key;
  }

  /**
   * A placeholder; key material is never printed.
   *
   * @return {@code SealKey[REDACTED]}
   */
  @Override
  public String toString() {
    return "SealKey" + Secret.PLACEHOLDER;
  }
}

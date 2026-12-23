package com.udibo.oauth2.bff;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.SealKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/** The AES-256-GCM keys the encrypted-cookie stores seal under. */
final class CookieKeys {
  /** HKDF {@code info} label for {@link EncryptedCookieSessionStore}'s key. */
  static final String SESSION_COOKIE_KEY_INFO = "udibo:oauth2:bff:session-cookie:v1";

  private static final int MIN_SECRET_BYTES = 16;
  private static final int MAX_HKDF_INFO_BYTES = 1024;
  private static final String CONTEXT = ":context:";

  private CookieKeys() {}

  /**
   * Derives one key per secret, in order, under {@code info} and the optional key context.
   *
   * @throws IllegalArgumentException when there is no secret, a secret is shorter than 16 bytes, or
   *     the key context is empty, ill-formed or too long
   */
  static List<SealKey> derive(List<Secret> secrets, String info, @Nullable String keyContext) {
    if (secrets.isEmpty()) {
      throw new IllegalArgumentException("secret must not be an empty list.");
    }
    String label = info;
    if (keyContext != null) {
      checkKeyContext(keyContext, info);
      label = info + CONTEXT + keyContext;
    }
    List<SealKey> keys = new ArrayList<>(secrets.size());
    for (Secret secret : secrets) {
      byte[] bytes = secret.expose().getBytes(StandardCharsets.UTF_8);
      if (bytes.length < MIN_SECRET_BYTES) {
        throw new IllegalArgumentException(
            "secret must be at least 16 bytes; 32+ bytes of entropy is recommended.");
      }
      keys.add(SealKey.derive(bytes, label));
    }
    return List.copyOf(keys);
  }

  private static void checkKeyContext(String keyContext, String info) {
    if (keyContext.isEmpty()) {
      throw new IllegalArgumentException(
          "keyContext must not be empty: an empty context binds the key to nothing. Pass a value"
              + " unique to this app or deployment, such as its client id or origin, or leave"
              + " keyContext unset.");
    }
    for (int i = 0; i < keyContext.length(); i++) {
      char c = keyContext.charAt(i);
      if (Character.isHighSurrogate(c)
          && i + 1 < keyContext.length()
          && Character.isLowSurrogate(keyContext.charAt(i + 1))) {
        i++;
      } else if (Character.isSurrogate(c)) {
        throw new IllegalArgumentException(
            "keyContext must be well-formed Unicode: it contains a lone surrogate, and contexts"
                + " that differ only in one derive the same key.");
      }
    }
    int maxBytes = MAX_HKDF_INFO_BYTES - (info + CONTEXT).getBytes(StandardCharsets.UTF_8).length;
    int bytes = keyContext.getBytes(StandardCharsets.UTF_8).length;
    if (bytes > maxBytes) {
      throw new IllegalArgumentException(
          "keyContext is too long: "
              + bytes
              + " bytes as UTF-8, and at most "
              + maxBytes
              + " fit the key derivation. Pass a short identifier such as the app's client id or"
              + " origin.");
    }
  }
}

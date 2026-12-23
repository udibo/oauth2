package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Binds a passwordless sign-in link to the browser that asked for it. The browser keeps a random
 * {@link #nonce()} (in a cookie, say); the emailed link carries only its SHA-256 as {@link
 * #binding()}, so a link opened in another browser can be told apart.
 *
 * @param nonce the browser's nonce: 43 base64url characters, kept by the browser and never put in
 *     the link
 * @param binding the nonce's SHA-256, base64url-encoded: what the link carries
 */
public record SignInLinkBinding(Secret nonce, String binding) {
  /** The query parameter a sign-in link carries its binding in. */
  public static final String PARAM = "binding";

  private static final Pattern NONCE_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{43}$");

  /**
   * Checks the fields.
   *
   * @param nonce the browser's nonce
   * @param binding the nonce's SHA-256, base64url-encoded
   */
  public SignInLinkBinding {
    Objects.requireNonNull(nonce, "nonce");
    Objects.requireNonNull(binding, "binding");
  }

  /**
   * Mints a new nonce and its binding.
   *
   * @return the binding
   */
  public static SignInLinkBinding create() {
    return create(null);
  }

  /**
   * Keeps the nonce a browser already holds, so its earlier links still work, or mints a new one
   * when it holds none or a malformed one.
   *
   * @param held the browser's nonce, or {@code null}
   * @return the binding
   */
  public static SignInLinkBinding create(@Nullable Secret held) {
    String kept = nonceText(held);
    if (kept == null) {
      kept = Crypto.randomToken(32);
    }
    return new SignInLinkBinding(Secret.of(kept), bindingOf(kept));
  }

  /**
   * Checks, in constant time, that a link's binding is the hash of the browser's nonce.
   *
   * @param nonce the nonce the browser holds, or {@code null}
   * @param binding the binding the link carries, or {@code null}
   * @return whether the browser is the one that asked for the link
   */
  public static boolean verify(@Nullable Secret nonce, @Nullable String binding) {
    String text = nonceText(nonce);
    if (text == null || binding == null) {
      return false;
    }
    return Crypto.timingSafeEqual(binding, bindingOf(text));
  }

  private static @Nullable String nonceText(@Nullable Secret nonce) {
    if (nonce == null) {
      return null;
    }
    String text = nonce.expose();
    return NONCE_PATTERN.matcher(text).matches() ? text : null;
  }

  private static String bindingOf(String nonce) {
    try {
      return Crypto.base64urlEncode(
          MessageDigest.getInstance("SHA-256").digest(nonce.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }
}

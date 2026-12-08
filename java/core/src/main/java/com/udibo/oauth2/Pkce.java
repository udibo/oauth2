package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * Proof Key for Code Exchange (RFC 7636): code verifiers, S256 code challenges and state values.
 *
 * <p>Only {@code S256} is a challenge method. {@code plain} is recognized as a method name so its
 * challenge syntax is checked, but it has no {@link ChallengeMethod}, so a {@code plain} challenge
 * never verifies.
 *
 * {@snippet :
 * Secret verifier = Pkce.generateCodeVerifier();
 * String challenge = Pkce.codeChallenge(verifier); // send with code_challenge_method=S256
 * boolean ok = Pkce.verifyCodeChallenge(verifier, challenge, "S256"); // true
 * }
 */
public final class Pkce {
  /** The shortest code verifier, in characters. */
  public static final int CODE_VERIFIER_MIN_LENGTH = 43;

  /** The longest code verifier, in characters. */
  public static final int CODE_VERIFIER_MAX_LENGTH = 128;

  /** The default and only supported challenge method name. */
  public static final String S256 = "S256";

  /** Turns a code verifier into its code challenge. */
  @FunctionalInterface
  public interface ChallengeMethod {
    /**
     * Computes the challenge.
     *
     * @param verifier the code verifier
     * @return the code challenge
     */
    String challenge(String verifier);
  }

  /** The challenge methods the library supports, by name: {@code S256} only. */
  public static final Map<String, ChallengeMethod> CHALLENGE_METHODS = Map.of(S256, Pkce::s256);

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

  private Pkce() {}

  /**
   * Whether {@code verifier} is 43 to 128 unreserved characters ({@code A-Z a-z 0-9 - . _ ~}).
   *
   * @param verifier the code verifier
   * @return whether it is valid
   */
  public static boolean isValidCodeVerifier(String verifier) {
    if (verifier.length() < CODE_VERIFIER_MIN_LENGTH
        || verifier.length() > CODE_VERIFIER_MAX_LENGTH) {
      return false;
    }
    for (int i = 0; i < verifier.length(); i++) {
      char c = verifier.charAt(i);
      boolean unreserved =
          (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9')
              || c == '-'
              || c == '.'
              || c == '_'
              || c == '~';
      if (!unreserved) {
        return false;
      }
    }
    return true;
  }

  /**
   * Whether a code challenge has valid syntax for its method. A {@code S256} or {@code plain}
   * challenge has code verifier syntax; another method is not checked here and fails when the
   * method is looked up.
   *
   * @param challenge the code challenge
   * @param method the method, or {@code null} for {@code S256}
   * @return whether the syntax is valid
   */
  public static boolean isValidCodeChallenge(String challenge, @Nullable String method) {
    String name = method == null ? S256 : method;
    if (!name.equals(S256) && !name.equals("plain")) {
      return true;
    }
    return isValidCodeVerifier(challenge);
  }

  /**
   * Generates a code verifier: 32 random bytes as base64url, 43 characters.
   *
   * @return the verifier
   */
  public static Secret generateCodeVerifier() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Secret.of(BASE64URL.encodeToString(bytes));
  }

  /**
   * The S256 code challenge for a verifier.
   *
   * @param verifier the code verifier
   * @return the base64url SHA-256 of the verifier
   */
  public static String codeChallenge(Secret verifier) {
    return s256(verifier.expose());
  }

  /**
   * Looks up a challenge method by name.
   *
   * @param methods the methods to choose from
   * @param method the method name, or {@code null} for {@code S256}
   * @return the method, or {@code null} when it is not in {@code methods}
   */
  public static @Nullable ChallengeMethod challengeMethod(
      Map<String, ChallengeMethod> methods, @Nullable String method) {
    return methods.get(method == null ? S256 : method);
  }

  /**
   * Whether {@code verifier} answers {@code challenge}, compared in constant time.
   *
   * @param verifier the code verifier the client presented
   * @param challenge the code challenge from the authorization request
   * @param method the method, or {@code null} for {@code S256}
   * @return whether the challenge is answered; {@code false} for any method but {@code S256}
   */
  public static boolean verifyCodeChallenge(
      Secret verifier, String challenge, @Nullable String method) {
    ChallengeMethod challengeMethod = challengeMethod(CHALLENGE_METHODS, method);
    if (challengeMethod == null) {
      return false;
    }
    return MessageDigest.isEqual(
        challengeMethod.challenge(verifier.expose()).getBytes(StandardCharsets.UTF_8),
        challenge.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Generates a random {@code state} value.
   *
   * @return a random UUID
   */
  public static String generateState() {
    return UUID.randomUUID().toString();
  }

  private static String s256(String verifier) {
    try {
      return BASE64URL.encodeToString(
          MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }
}

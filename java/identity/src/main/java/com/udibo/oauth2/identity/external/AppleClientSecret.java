package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Sign in with Apple client secrets. Apple's "client secret" is a short-lived ES256 JWT the app
 * signs with its {@code .p8} key: {@link #generate} signs one, and {@link
 * AppleClientSecretFactory#create} caches it and signs a new one before it expires.
 */
public final class AppleClientSecret {
  /** The audience of the client-secret JWT. */
  public static final String APPLE_AUDIENCE = "https://appleid.apple.com";

  /** Apple's cap on a client secret's lifetime: six months (15,777,000 seconds). */
  public static final Duration MAX_TTL = Duration.ofMinutes(262_950);

  /** The default client-secret lifetime, 180 days, under Apple's cap. */
  public static final Duration DEFAULT_TTL = Duration.ofDays(180);

  /** How long before expiry the caching factory signs a new secret by default: one hour. */
  public static final Duration DEFAULT_RENEW_BEFORE = Duration.ofHours(1);

  private AppleClientSecret() {}

  /** A signed secret and its {@code exp}, in seconds since 1970. */
  record Signed(Secret secret, long expiresAt) {}

  /**
   * Signs one client secret: an ES256 JWT with header {@code alg}, {@code typ} ({@code JWT}) and
   * {@code kid}, and claims {@code iss} (team id), {@code iat}, {@code exp}, {@code aud} ({@link
   * #APPLE_AUDIENCE}) and {@code sub} (Services ID). In a long-lived process use {@link
   * AppleClientSecretFactory#create}, which caches the secret.
   *
   * @param options the key material
   * @return the client secret
   * @throws ExternalAuthException {@code configuration} naming the input at fault: an empty team
   *     id, key id or client id, a {@code .p8} that is not a P-256 PKCS#8 key, or a lifetime under
   *     one second, over {@link #MAX_TTL}, or not whole seconds
   */
  public static Secret generate(AppleClientSecretOptions options) throws ExternalAuthException {
    return sign(options).secret();
  }

  static Signed sign(AppleClientSecretOptions options) throws ExternalAuthException {
    String teamId = requireNonEmpty(options, options.teamId(), "team id");
    String keyId = requireNonEmpty(options, options.keyId(), "key id");
    String clientId = requireNonEmpty(options, options.clientId(), "client id (Services ID)");
    Duration ttl = options.expiresIn();
    if (ttl.getSeconds() <= 0 || ttl.compareTo(MAX_TTL) > 0 || ttl.getNano() != 0) {
      throw configError(
          options,
          "Apple client secret TTL must be a whole number of seconds between 1 and "
              + MAX_TTL.toSeconds()
              + " (6 months); got "
              + (ttl.toNanos() / 1e9)
              + ".");
    }
    PrivateKey key = importKey(options);
    long now = Math.floorDiv(options.clock().millis(), 1000L);
    long exp = now + ttl.toSeconds();
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", "ES256");
    header.put("typ", "JWT");
    header.put("kid", keyId);
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("iss", teamId);
    payload.put("iat", now);
    payload.put("exp", exp);
    payload.put("aud", APPLE_AUDIENCE);
    payload.put("sub", clientId);
    String jwt = Jws.sign(header, payload, new Jwk.JwsKey("ES256", keyId, key));
    return new Signed(Secret.of(jwt), exp);
  }

  private static String requireNonEmpty(
      AppleClientSecretOptions options, String value, String field) throws ExternalAuthException {
    String trimmed = value.strip();
    if (trimmed.isEmpty()) {
      throw configError(
          options, "Apple " + field + " is empty — set it from the Apple Developer console.");
    }
    return trimmed;
  }

  private static ExternalAuthException configError(
      AppleClientSecretOptions options, String message) {
    return new ExternalAuthException(
        options.providerId(), ExternalAuthErrorCode.CONFIGURATION, message);
  }

  private static PrivateKey importKey(AppleClientSecretOptions options)
      throws ExternalAuthException {
    String body = stripPemArmor(options.privateKey().expose()).replaceAll("\\s+", "");
    if (body.isEmpty()) {
      throw configError(
          options,
          "the Apple private key (.p8) is empty. Paste the PKCS#8 PEM contents of the"
              + " AuthKey_*.p8 file Apple lets you download once.");
    }
    byte[] der;
    try {
      der = Base64.getDecoder().decode(body);
    } catch (IllegalArgumentException e) {
      throw configError(
          options,
          "the Apple private key (.p8) is not valid base64/PEM ("
              + ExternalShared.describe(e)
              + ").");
    }
    String problem;
    try {
      PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
      if (key instanceof ECPrivateKey ec && sameCurve(ec.getParams(), p256())) {
        return key;
      }
      problem = "the key is not on the P-256 curve";
    } catch (GeneralSecurityException | RuntimeException e) {
      problem = "not a PKCS#8 EC private key";
    }
    throw configError(
        options,
        "the Apple private key (.p8) could not be imported as a P-256 (ES256) key ("
            + problem
            + "). Confirm you downloaded a \"Sign in with Apple\" key and pasted it unmodified.");
  }

  private static ECParameterSpec p256() throws GeneralSecurityException {
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
    parameters.init(new ECGenParameterSpec("secp256r1"));
    return parameters.getParameterSpec(ECParameterSpec.class);
  }

  private static boolean sameCurve(ECParameterSpec a, ECParameterSpec b) {
    return a.getCurve().equals(b.getCurve())
        && a.getGenerator().equals(b.getGenerator())
        && a.getOrder().equals(b.getOrder());
  }

  /** Removes every {@code -----BEGIN ...-----} and {@code -----END ...-----} marker. */
  static String stripPemArmor(String pem) {
    return pem.replaceAll("-----(BEGIN|END) [^-]+-----", "");
  }
}

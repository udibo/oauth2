package com.udibo.oauth2;

import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import com.udibo.oauth2.internal.Keys;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * A ready-to-use signing key: the private half signs ID tokens and JWT access tokens, and the
 * public JWK is published from the JWKS endpoint.
 *
 * <p>Generate a key once with {@link #generate(SigningAlgorithm)}, keep {@link #exportJwk()} in a
 * secret manager, and load it on boot with {@link #fromJwk(Secret)}, so every instance of a
 * multi-instance deployment signs with the same key. A key generated per instance would fail
 * verification across instances.
 *
 * <p>The private key is held like a {@link Secret}: {@link #toString()} names only the {@code kid}
 * and algorithm, and {@link #exportJwk()} is the only way to read the private members.
 *
 * {@snippet :
 * SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
 * Secret stored = key.exportJwk(); // keep in a secret manager
 * SigningKey loaded = SigningKey.fromJwk(stored);
 * }
 */
public final class SigningKey {
  private static final Map<String, List<String>> PRIVATE_MEMBERS =
      Map.of(
          "EC", List.of("kty", "crv", "x", "y", "d"),
          "RSA", List.of("kty", "n", "e", "d", "p", "q", "dp", "dq", "qi"),
          "AKP", List.of("kty", "pub", "priv"));

  private final String kid;
  private final SigningAlgorithm alg;
  private final Jwk.JwsKey privateKey;
  private final Map<String, Object> publicJwk;
  private final Secret privateJwk;

  private SigningKey(
      String kid, SigningAlgorithm alg, Map<String, ? extends @Nullable Object> jwk) {
    this.kid = kid;
    this.alg = alg;
    Map<String, @Nullable Object> members = new LinkedHashMap<>();
    for (String name : Objects.requireNonNull(PRIVATE_MEMBERS.get(alg.keyType()))) {
      Object value = jwk.get(name);
      if (value != null) {
        members.put(name, value);
      }
    }
    members.put("kid", kid);
    members.put("alg", alg.value());
    this.privateKey = Jwk.importPrivate(members);
    Map<String, Object> pub = new LinkedHashMap<>(Keys.publicJwk(members));
    pub.put("kid", kid);
    this.publicJwk = Collections.unmodifiableMap(pub);
    this.privateJwk = Secret.of(Json.write(members));
  }

  /**
   * Generates a new key with a random {@code kid}. RS256 keys are 2048-bit.
   *
   * @param alg the algorithm
   * @return the key
   * @throws IllegalArgumentException when the platform cannot generate it, such as ML-DSA below JDK
   *     24
   */
  public static SigningKey generate(SigningAlgorithm alg) {
    Map<String, Object> jwk;
    try {
      jwk = Keys.generate(alg.value());
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException(
          alg.keyType().equals("AKP")
              ? alg + " signing needs JDK 24 or later"
              : "could not generate a " + alg + " signing key",
          e);
    }
    return new SigningKey((String) Objects.requireNonNull(jwk.get("kid")), alg, jwk);
  }

  /**
   * Imports a key exported with {@link #exportJwk()}.
   *
   * @param jwk the private JWK as JSON
   * @return the key
   * @throws IllegalArgumentException as {@link #fromJwk(Map)} does, or when the JSON is not an
   *     object
   */
  public static SigningKey fromJwk(Secret jwk) {
    Map<String, @Nullable Object> members;
    try {
      members = Json.parseObject(jwk.expose().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("the signing key is not a JSON object");
    }
    return fromJwk(members);
  }

  /**
   * Imports a private JWK. The algorithm is the JWK's {@code alg}, or RS256 for an RSA key and
   * ES256 otherwise when it has none; an ML-DSA key is an RFC 9964 {@code AKP} JWK, whose {@code
   * alg} is required. A JWK with a {@code kid} keeps it. One without gets its RFC 7638 thumbprint,
   * so every instance importing the same key publishes and stamps the same {@code kid}.
   *
   * @param jwk the private JWK's members
   * @return the key
   * @throws IllegalArgumentException when the {@code alg} is unsupported or does not match the key
   *     type, an RSA modulus is shorter than 2048 bits, {@code kid} is not a string, the key does
   *     not import, or its public members do not verify a signature its private key makes
   */
  public static SigningKey fromJwk(Map<String, ? extends @Nullable Object> jwk) {
    Object kidValue = jwk.get("kid");
    if (kidValue != null && !(kidValue instanceof String)) {
      throw new IllegalArgumentException("the signing key's kid must be a string");
    }
    SigningAlgorithm alg = algorithmOf(jwk);
    SigningKey key;
    try {
      String kid = kidValue instanceof String value ? value : Jwk.thumbprint(jwk);
      key = new SigningKey(kid, alg, jwk);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("could not import the " + alg + " signing key", e);
    }
    String probe = key.signJwt(Map.of(), Map.of());
    if (verifyJwt(probe, key.publicJwk).isEmpty()) {
      throw new IllegalArgumentException(
          "the " + alg + " signing key's public half does not verify its own signature");
    }
    return key;
  }

  /**
   * The key id, stamped into JWS headers and the JWKS entry.
   *
   * @return the key id
   */
  public String kid() {
    return kid;
  }

  /**
   * The algorithm the key signs with.
   *
   * @return the algorithm
   */
  public SigningAlgorithm alg() {
    return alg;
  }

  /**
   * The public JWK served from the JWKS endpoint: the key type's public members, {@code kid},
   * {@code alg} and {@code use: sig}.
   *
   * @return the public JWK, unmodifiable
   */
  public Map<String, Object> publicJwk() {
    return publicJwk;
  }

  /**
   * The key, private members included, as a JWK in JSON with its {@code kid} and {@code alg}, for a
   * secret manager. Guard it like any credential.
   *
   * @return the private JWK as JSON
   */
  public Secret exportJwk() {
    return privateJwk;
  }

  /**
   * Signs a compact JWS ({@code header.payload.signature}), the primitive behind ID tokens and JWT
   * access tokens. The header is {@code alg}, {@code typ: JWT} and {@code kid}, in that order, with
   * {@code header}'s members replacing or following them; {@code alg} always stays the key's.
   *
   * @param payload the claims, serialized in iteration order
   * @param header further header members
   * @return the compact JWS
   */
  public String signJwt(
      Map<String, ? extends @Nullable Object> payload,
      Map<String, ? extends @Nullable Object> header) {
    Map<String, @Nullable Object> members = new LinkedHashMap<>();
    members.put("alg", alg.value());
    members.put("typ", "JWT");
    members.put("kid", kid);
    members.putAll(header);
    members.put("alg", alg.value());
    return Jws.sign(members, payload, privateKey);
  }

  /**
   * Verifies a compact JWS against a public JWK as {@link #verifyJwt(String, Map, Clock, boolean)}
   * does, with the system clock and expiry checked.
   *
   * @param jwt the compact JWS
   * @param publicJwk the public JWK
   * @return the payload, or empty when the token does not verify
   */
  public static Optional<Map<String, @Nullable Object>> verifyJwt(
      String jwt, Map<String, ? extends @Nullable Object> publicJwk) {
    return verifyJwt(jwt, publicJwk, Clock.systemUTC(), false);
  }

  /**
   * Verifies a compact JWS against a public JWK and returns its payload: empty when the signature
   * or shape is invalid, the header's {@code alg} is not the key's algorithm, the header has {@code
   * crit}, or a numeric {@code exp} is not in the future. The key's algorithm is its JWK {@code
   * alg}, else RS256 for an RSA key and ES256 otherwise. Nothing else is checked: a payload with no
   * {@code exp} passes, and {@code iss}, {@code aud} and {@code nbf} are the caller's to check.
   * Resource servers should use {@link JwksTokenReader} instead.
   *
   * @param jwt the compact JWS
   * @param publicJwk the public JWK
   * @param clock the time source for the {@code exp} check
   * @param ignoreExpiration accept a payload whose {@code exp} has passed: only for a token used as
   *     a hint, such as RP-initiated logout's {@code id_token_hint}, never for one that authorizes
   * @return the payload, or empty when the token does not verify
   */
  public static Optional<Map<String, @Nullable Object>> verifyJwt(
      String jwt,
      Map<String, ? extends @Nullable Object> publicJwk,
      Clock clock,
      boolean ignoreExpiration) {
    Jwk.JwsKey key;
    try {
      algorithmOf(publicJwk);
      key = Jwk.importPublic(publicJwk);
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    Optional<Jws.Verified> verified =
        ignoreExpiration
            ? Jws.verifySignature(jwt, key)
            : Jws.verify(jwt, key, clock.instant(), Duration.ZERO);
    return verified.map(Jws.Verified::payload);
  }

  private static SigningAlgorithm algorithmOf(Map<String, ? extends @Nullable Object> jwk) {
    Object kty = jwk.get("kty");
    Object algValue = jwk.get("alg");
    SigningAlgorithm alg;
    if (algValue == null) {
      alg = "RSA".equals(kty) ? SigningAlgorithm.RS256 : SigningAlgorithm.ES256;
    } else {
      alg = algValue instanceof String name ? SigningAlgorithm.fromValue(name).orElse(null) : null;
      if (alg == null) {
        throw new IllegalArgumentException("unsupported signing key algorithm: " + algValue);
      }
    }
    if (!alg.keyType().equals(kty)) {
      throw new IllegalArgumentException(
          "a " + alg + " signing key must be a " + alg.keyType() + " JWK");
    }
    if (alg == SigningAlgorithm.RS256) {
      int bytes;
      try {
        bytes =
            jwk.get("n") instanceof String n
                ? com.udibo.oauth2.internal.Base64Url.decodeStrict(n).length
                : 0;
      } catch (IllegalArgumentException e) {
        bytes = 0;
      }
      if (bytes < Jwk.MIN_RSA_BITS / 8) {
        throw new IllegalArgumentException(
            "an RS256 signing key needs a modulus of at least 2048 bits");
      }
    }
    return alg;
  }

  /**
   * Names the key's id and algorithm, never its private members.
   *
   * @return {@code SigningKey[kid=..., alg=...]}
   */
  @Override
  public String toString() {
    return "SigningKey[kid=" + kid + ", alg=" + alg + "]";
  }
}

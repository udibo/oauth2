package com.udibo.oauth2.internal;

import com.udibo.oauth2.crypto.Crypto;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * JSON Web Keys (RFC 7517): thumbprints, and import of the keys the library signs and verifies
 * with. Members are read from a parsed JSON object.
 */
public final class Jwk {
  /** The members RFC 7638 hashes for each key type, in lexicographic order. */
  private static final Map<String, List<String>> THUMBPRINT_MEMBERS =
      Map.of(
          "AKP", List.of("alg", "kty", "pub"),
          "EC", List.of("crv", "kty", "x", "y"),
          "OKP", List.of("crv", "kty", "x"),
          "RSA", List.of("e", "kty", "n"));

  private static final ECParameterSpec P256 = p256();

  /** The smallest RSA modulus the library accepts, in bits. */
  public static final int MIN_RSA_BITS = 2048;

  private Jwk() {}

  /**
   * A key ready to sign or verify, with the JWS algorithm it is for.
   *
   * @param alg the JWS algorithm
   * @param kid the key id, or {@code null}
   * @param key the JDK key: private to sign, public to verify
   */
  public record JwsKey(String alg, @Nullable String kid, Key key) {}

  /**
   * The RFC 7638 SHA-256 thumbprint, base64url without padding.
   *
   * @param jwk the key's members
   * @return the thumbprint
   * @throws IllegalArgumentException for an unknown key type or a missing required member
   */
  public static String thumbprint(Map<String, ? extends @Nullable Object> jwk) {
    List<String> members =
        jwk.get("kty") instanceof String kty ? THUMBPRINT_MEMBERS.get(kty) : null;
    if (members == null) {
      throw new IllegalArgumentException("cannot compute a JWK thumbprint for this key type");
    }
    Map<String, Object> canonical = new LinkedHashMap<>();
    for (String member : members) {
      if (!(jwk.get(member) instanceof String value)) {
        throw new IllegalArgumentException(
            "cannot compute a JWK thumbprint without the \"" + member + "\" member");
      }
      canonical.put(member, value);
    }
    try {
      return Crypto.base64urlEncode(
          MessageDigest.getInstance("SHA-256")
              .digest(Json.write(canonical).getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }

  /**
   * Imports a public key for verification. The algorithm is the key's {@code alg} member when it
   * has one; otherwise ES256 for a P-256 key and RS256 for an RSA key. An {@code AKP} key must name
   * its ML-DSA parameter set, and needs JDK 24 or later.
   *
   * @param jwk the key's members
   * @return the key
   * @throws IllegalArgumentException when the key is malformed, not on its curve, smaller than 2048
   *     bits (RSA), or of a type or algorithm the library does not verify
   */
  public static JwsKey importPublic(Map<String, ? extends @Nullable Object> jwk) {
    String kty = string(jwk, "kty");
    String alg = algorithm(jwk, kty);
    try {
      Key key =
          switch (alg) {
            case "ES256" -> {
              BigInteger x = coordinate(jwk, "x");
              BigInteger y = coordinate(jwk, "y");
              checkOnCurve(x, y);
              yield KeyFactory.getInstance("EC")
                  .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
            }
            case "RS256" -> {
              RSAPublicKey rsa =
                  (RSAPublicKey)
                      KeyFactory.getInstance("RSA")
                          .generatePublic(
                              new RSAPublicKeySpec(unsigned(jwk, "n"), unsigned(jwk, "e")));
              checkRsa(rsa.getModulus(), rsa.getPublicExponent());
              yield rsa;
            }
            default -> MlDsa.publicKey(alg, Base64Url.decodeStrict(string(jwk, "pub")));
          };
      return new JwsKey(alg, optionalString(jwk, "kid"), key);
    } catch (GeneralSecurityException e) {
      throw new IllegalArgumentException("invalid JWK", e);
    }
  }

  /**
   * Imports a private key for signing.
   *
   * @param jwk the key's members, private members included
   * @return the key
   * @throws IllegalArgumentException when the key is malformed or unsupported
   */
  public static JwsKey importPrivate(Map<String, ? extends @Nullable Object> jwk) {
    JwsKey pub = importPublic(jwk);
    try {
      Key key =
          switch (pub.alg()) {
            case "ES256" -> {
              BigInteger d = new BigInteger(1, fixed(jwk, "d", 32));
              if (d.signum() == 0 || d.compareTo(P256.getOrder()) >= 0) {
                throw new IllegalArgumentException("invalid EC private key");
              }
              yield KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(d, P256));
            }
            case "RS256" ->
                KeyFactory.getInstance("RSA")
                    .generatePrivate(
                        new RSAPrivateCrtKeySpec(
                            unsigned(jwk, "n"),
                            unsigned(jwk, "e"),
                            unsigned(jwk, "d"),
                            unsigned(jwk, "p"),
                            unsigned(jwk, "q"),
                            unsigned(jwk, "dp"),
                            unsigned(jwk, "dq"),
                            unsigned(jwk, "qi")));
            default -> MlDsa.privateKey(pub.alg(), Base64Url.decodeStrict(string(jwk, "priv")));
          };
      return new JwsKey(pub.alg(), pub.kid(), key);
    } catch (GeneralSecurityException e) {
      throw new IllegalArgumentException("invalid JWK", e);
    }
  }

  private static String algorithm(Map<String, ? extends @Nullable Object> jwk, String kty) {
    String alg = optionalString(jwk, "alg");
    String implied =
        switch (kty) {
          case "EC" -> "P-256".equals(optionalString(jwk, "crv")) ? "ES256" : null;
          case "RSA" -> "RS256";
          case "AKP" -> alg != null && MlDsa.PARAMS.containsKey(alg) ? alg : null;
          default -> null;
        };
    if (implied == null || (alg != null && !alg.equals(implied))) {
      throw new IllegalArgumentException("unsupported JWK type or algorithm");
    }
    return implied;
  }

  private static void checkOnCurve(BigInteger x, BigInteger y) {
    BigInteger p = ((java.security.spec.ECFieldFp) P256.getCurve().getField()).getP();
    if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
      throw new IllegalArgumentException("EC point out of range");
    }
    BigInteger left = y.multiply(y).mod(p);
    BigInteger right =
        x.pow(3).add(P256.getCurve().getA().multiply(x)).add(P256.getCurve().getB()).mod(p);
    if (!left.equals(right)) {
      throw new IllegalArgumentException("EC point is not on P-256");
    }
  }

  private static void checkRsa(BigInteger n, BigInteger e) {
    if (n.bitLength() < MIN_RSA_BITS) {
      throw new IllegalArgumentException("RSA keys must be at least 2048 bits");
    }
    if (!e.testBit(0) || e.compareTo(BigInteger.ONE) <= 0) {
      throw new IllegalArgumentException("invalid RSA public exponent");
    }
  }

  private static BigInteger coordinate(Map<String, ? extends @Nullable Object> jwk, String name) {
    return new BigInteger(1, fixed(jwk, name, 32));
  }

  private static byte[] fixed(Map<String, ? extends @Nullable Object> jwk, String name, int size) {
    byte[] bytes = Base64Url.decodeStrict(string(jwk, name));
    if (bytes.length != size) {
      throw new IllegalArgumentException("JWK member \"" + name + "\" has the wrong length");
    }
    return bytes;
  }

  private static BigInteger unsigned(Map<String, ? extends @Nullable Object> jwk, String name) {
    byte[] bytes = Base64Url.decodeStrict(string(jwk, name));
    if (bytes.length == 0) {
      throw new IllegalArgumentException("JWK member \"" + name + "\" is empty");
    }
    return new BigInteger(1, bytes);
  }

  private static String string(Map<String, ? extends @Nullable Object> jwk, String name) {
    if (jwk.get(name) instanceof String value) {
      return value;
    }
    throw new IllegalArgumentException("JWK member \"" + name + "\" is missing");
  }

  private static @Nullable String optionalString(
      Map<String, ? extends @Nullable Object> jwk, String name) {
    Object value = jwk.get(name);
    if (value == null) {
      return null;
    }
    if (value instanceof String s) {
      return s;
    }
    throw new IllegalArgumentException("JWK member \"" + name + "\" is not a string");
  }

  private static ECParameterSpec p256() {
    try {
      AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
      parameters.init(new ECGenParameterSpec("secp256r1"));
      return parameters.getParameterSpec(ECParameterSpec.class);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("every Java platform has P-256", e);
    }
  }
}

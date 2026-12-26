package com.udibo.oauth2.internal;

import com.udibo.oauth2.crypto.Crypto;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/** Signing key generation and the public form of a key, as JWKs. */
public final class Keys {
  private Keys() {}

  /**
   * Generates a signing key: ES256 (P-256), RS256 (2048-bit, e = 65537) or an ML-DSA parameter set
   * supported by the JDK. The result is a private JWK with a random {@code kid} and its {@code
   * alg}.
   *
   * @param alg the JWS algorithm
   * @return the private JWK
   * @throws IllegalArgumentException for an algorithm the library does not sign with, or ML-DSA on
   *     a JDK without ML-DSA support
   */
  public static Map<String, Object> generate(String alg) {
    Map<String, Object> jwk = new LinkedHashMap<>();
    try {
      switch (alg) {
        case "ES256" -> {
          KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
          generator.initialize(new ECGenParameterSpec("secp256r1"));
          KeyPair pair = generator.generateKeyPair();
          ECPublicKey pub = (ECPublicKey) pair.getPublic();
          jwk.put("kty", "EC");
          jwk.put("crv", "P-256");
          jwk.put("x", fixed(pub.getW().getAffineX(), 32));
          jwk.put("y", fixed(pub.getW().getAffineY(), 32));
          jwk.put("d", fixed(((ECPrivateKey) pair.getPrivate()).getS(), 32));
        }
        case "RS256" -> {
          KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
          generator.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
          KeyPair pair = generator.generateKeyPair();
          RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
          RSAPrivateCrtKey priv = (RSAPrivateCrtKey) pair.getPrivate();
          jwk.put("kty", "RSA");
          jwk.put("n", unsigned(pub.getModulus()));
          jwk.put("e", unsigned(pub.getPublicExponent()));
          jwk.put("d", unsigned(priv.getPrivateExponent()));
          jwk.put("p", unsigned(priv.getPrimeP()));
          jwk.put("q", unsigned(priv.getPrimeQ()));
          jwk.put("dp", unsigned(priv.getPrimeExponentP()));
          jwk.put("dq", unsigned(priv.getPrimeExponentQ()));
          jwk.put("qi", unsigned(priv.getCrtCoefficient()));
        }
        default -> {
          MlDsa.params(alg);
          MlDsa.keyFactory();
          KeyPair pair = KeyPairGenerator.getInstance(alg).generateKeyPair();
          jwk.put("kty", "AKP");
          jwk.put(
              "pub",
              Crypto.base64urlEncode(MlDsa.rawPublicKey(alg, pair.getPublic().getEncoded())));
          jwk.put("priv", Crypto.base64urlEncode(MlDsa.seed(pair.getPrivate().getEncoded())));
        }
      }
    } catch (GeneralSecurityException e) {
      throw new IllegalArgumentException("cannot generate a " + alg + " key", e);
    }
    jwk.put("kid", UUID.randomUUID().toString());
    jwk.put("alg", alg);
    return Collections.unmodifiableMap(jwk);
  }

  /**
   * The public JWK of a key: only its public members, then {@code kid}, {@code alg} and {@code use:
   * sig}.
   *
   * @param jwk a public or private JWK the library signs with
   * @return the public JWK
   * @throws IllegalArgumentException when the key is malformed or unsupported
   */
  public static Map<String, Object> publicJwk(Map<String, ? extends @Nullable Object> jwk) {
    Jwk.JwsKey key = Jwk.importPublic(jwk);
    Map<String, Object> pub = new LinkedHashMap<>();
    String[] members =
        switch (key.alg()) {
          case "ES256" -> new String[] {"kty", "crv", "x", "y"};
          case "RS256" -> new String[] {"kty", "n", "e"};
          default -> new String[] {"kty", "pub"};
        };
    for (String member : members) {
      pub.put(member, java.util.Objects.requireNonNull(jwk.get(member)));
    }
    if (key.kid() != null) {
      pub.put("kid", key.kid());
    }
    pub.put("alg", key.alg());
    pub.put("use", "sig");
    return Collections.unmodifiableMap(pub);
  }

  private static String fixed(BigInteger n, int size) {
    byte[] bytes = n.toByteArray();
    byte[] out = new byte[size];
    int copy = Math.min(bytes.length, size);
    System.arraycopy(bytes, bytes.length - copy, out, size - copy, copy);
    return Crypto.base64urlEncode(out);
  }

  private static String unsigned(BigInteger n) {
    byte[] bytes = n.toByteArray();
    return Crypto.base64urlEncode(
        bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes);
  }
}

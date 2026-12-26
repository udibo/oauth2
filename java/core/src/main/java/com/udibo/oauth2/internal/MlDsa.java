package com.udibo.oauth2.internal;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Map;

/**
 * ML-DSA (FIPS 204) keys as RFC 9964 {@code AKP} JWKs hold them: the raw public key in {@code pub}
 * and the 32-byte seed in {@code priv}. For ML-DSA, use JDK 24 or later or a JDK 21 build with
 * ML-DSA support.
 */
final class MlDsa {
  /** The parameter sets: OID last byte, public key size and signature size. */
  record Params(int oid, int publicKeyBytes, int signatureBytes) {}

  static final Map<String, Params> PARAMS =
      Map.of(
          "ML-DSA-44", new Params(0x11, 1312, 2420),
          "ML-DSA-65", new Params(0x12, 1952, 3309),
          "ML-DSA-87", new Params(0x13, 2592, 4627));

  static final int SEED_BYTES = 32;

  private MlDsa() {}

  static boolean isAvailable() {
    try {
      KeyFactory.getInstance("ML-DSA");
      return true;
    } catch (NoSuchAlgorithmException e) {
      return false;
    }
  }

  static KeyFactory keyFactory() {
    try {
      return KeyFactory.getInstance("ML-DSA");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalArgumentException("ML-DSA is unavailable. " + Jws.ML_DSA_GUIDANCE, e);
    }
  }

  static Params params(String alg) {
    Params params = PARAMS.get(alg);
    if (params == null) {
      throw new IllegalArgumentException("unsupported ML-DSA parameter set");
    }
    return params;
  }

  static Key publicKey(String alg, byte[] raw) throws GeneralSecurityException {
    Params params = params(alg);
    if (raw.length != params.publicKeyBytes()) {
      throw new IllegalArgumentException("ML-DSA public key has the wrong length");
    }
    byte[] bitString = new byte[raw.length + 1];
    System.arraycopy(raw, 0, bitString, 1, raw.length);
    byte[] spki = sequence(algorithmIdentifier(params), tlv(0x03, bitString));
    return keyFactory().generatePublic(new X509EncodedKeySpec(spki));
  }

  static Key privateKey(String alg, byte[] seed) throws GeneralSecurityException {
    Params params = params(alg);
    if (seed.length != SEED_BYTES) {
      throw new IllegalArgumentException("ML-DSA seed has the wrong length");
    }
    byte[] pkcs8 =
        sequence(
            new byte[] {0x02, 0x01, 0x00}, algorithmIdentifier(params), tlv(0x04, tlv(0x80, seed)));
    return keyFactory().generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
  }

  /** The raw public key: the last bytes of the SubjectPublicKeyInfo. */
  static byte[] rawPublicKey(String alg, byte[] spki) {
    int size = params(alg).publicKeyBytes();
    return Arrays.copyOfRange(spki, spki.length - size, spki.length);
  }

  /** The seed from a PKCS #8 encoding in the seed or both format. */
  static byte[] seed(byte[] pkcs8) {
    for (int i = 0; i + 2 + SEED_BYTES <= pkcs8.length; i++) {
      if ((pkcs8[i] & 0xFF) == 0x80 && pkcs8[i + 1] == SEED_BYTES) {
        return Arrays.copyOfRange(pkcs8, i + 2, i + 2 + SEED_BYTES);
      }
    }
    throw new IllegalStateException("the JDK did not encode the ML-DSA seed");
  }

  private static byte[] algorithmIdentifier(Params params) {
    byte[] oid = {0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) params.oid()};
    return tlv(0x30, tlv(0x06, oid));
  }

  private static byte[] sequence(byte[]... parts) {
    ByteArrayOutputStream body = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      body.writeBytes(part);
    }
    return tlv(0x30, body.toByteArray());
  }

  private static byte[] tlv(int tag, byte[] value) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(value.length + 4);
    out.write(tag);
    int length = value.length;
    if (length < 0x80) {
      out.write(length);
    } else if (length < 0x100) {
      out.write(0x81);
      out.write(length);
    } else {
      out.write(0x82);
      out.write(length >> 8);
      out.write(length & 0xFF);
    }
    out.writeBytes(value);
    return out.toByteArray();
  }
}

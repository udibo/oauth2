package com.udibo.oauth2.identity;

import com.udibo.oauth2.crypto.Crypto;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** Keys, COSE keys, authenticator data and signatures for the WebAuthn tests. */
final class PasskeyFixtures {
  static final String RP_ID = "login.example.com";
  static final String ORIGIN = "https://login.example.com";
  static final String CHALLENGE = "c2lnbi1tZQ";

  private PasskeyFixtures() {}

  /** A generated key pair and its COSE public key. */
  @SuppressWarnings("ArrayRecordComponent")
  record TestKey(PasskeyAlgorithm algorithm, KeyPair pair, byte[] cose) {
    byte[] sign(byte[] message) throws GeneralSecurityException {
      Signature signer =
          Signature.getInstance(
              switch (algorithm) {
                case ES256 -> "SHA256withECDSA";
                case RS256 -> "SHA256withRSA";
                case EDDSA -> "Ed25519";
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "ML-DSA";
              });
      signer.initSign(pair.getPrivate());
      signer.update(message);
      return signer.sign();
    }
  }

  static boolean mlDsaAvailable() {
    try {
      KeyPairGenerator.getInstance("ML-DSA-44");
      return true;
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  static TestKey key(PasskeyAlgorithm algorithm) throws GeneralSecurityException {
    Map<Object, Object> cose = new LinkedHashMap<>();
    KeyPair pair;
    switch (algorithm) {
      case ES256 -> {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        pair = generator.generateKeyPair();
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        cose.put(1, 2);
        cose.put(3, -7);
        cose.put(-1, 1);
        cose.put(-2, fixed(pub.getW().getAffineX(), 32));
        cose.put(-3, fixed(pub.getW().getAffineY(), 32));
      }
      case EDDSA -> {
        pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] spki = pair.getPublic().getEncoded();
        cose.put(1, 1);
        cose.put(3, -8);
        cose.put(-1, 6);
        cose.put(-2, Arrays.copyOfRange(spki, spki.length - 32, spki.length));
      }
      case RS256 -> {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pair = generator.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        cose.put(1, 3);
        cose.put(3, -257);
        cose.put(-1, unsigned(pub.getModulus()));
        cose.put(-2, unsigned(pub.getPublicExponent()));
      }
      default -> {
        pair = KeyPairGenerator.getInstance(algorithm.value()).generateKeyPair();
        int size =
            switch (algorithm) {
              case ML_DSA_44 -> 1312;
              case ML_DSA_65 -> 1952;
              default -> 2592;
            };
        byte[] spki = pair.getPublic().getEncoded();
        cose.put(1, 7);
        cose.put(3, (int) algorithm.coseId());
        cose.put(-1, Arrays.copyOfRange(spki, spki.length - size, spki.length));
      }
    }
    return new TestKey(algorithm, pair, CborEncoder.encode(cose));
  }

  static byte[] fixed(BigInteger n, int size) {
    byte[] bytes = unsigned(n);
    byte[] out = new byte[size];
    System.arraycopy(bytes, 0, out, size - bytes.length, bytes.length);
    return out;
  }

  static byte[] unsigned(BigInteger n) {
    byte[] bytes = n.toByteArray();
    return bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
  }

  static byte[] sha256(byte[] bytes) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(bytes);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static byte[] authData(String rpId, int flags, long count, byte[] tail) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
    out.write(flags);
    out.write((int) (count >> 24));
    out.write((int) (count >> 16));
    out.write((int) (count >> 8));
    out.write((int) count);
    out.writeBytes(tail);
    return out.toByteArray();
  }

  static byte[] attestedTail(byte[] credentialId, byte[] coseKey) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(new byte[16]);
    out.write(credentialId.length >> 8);
    out.write(credentialId.length & 0xFF);
    out.writeBytes(credentialId);
    out.writeBytes(coseKey);
    return out.toByteArray();
  }

  static String clientData(String type, String extra) {
    String json =
        "{\"type\":\""
            + type
            + "\",\"challenge\":\""
            + CHALLENGE
            + "\",\"origin\":\""
            + ORIGIN
            + "\""
            + extra
            + "}";
    return Crypto.base64urlEncode(json.getBytes(StandardCharsets.UTF_8));
  }

  static String attestationObject(byte[] authData) {
    Map<Object, Object> object = new LinkedHashMap<>();
    object.put("fmt", "none");
    object.put("attStmt", Map.of());
    object.put("authData", authData);
    return Crypto.base64urlEncode(CborEncoder.encode(object));
  }
}

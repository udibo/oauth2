package com.udibo.oauth2.testing;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCredentialDescriptor;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A software authenticator for the passkey service tests: it creates discoverable credentials and
 * signs assertions the way a browser and authenticator would.
 */
final class TestAuthenticator {
  static final int FLAG_UP = 1;
  static final int FLAG_UV = 1 << 2;
  static final int FLAG_BE = 1 << 3;
  static final int FLAG_BS = 1 << 4;
  static final int FLAG_AT = 1 << 6;

  /** One credential the authenticator holds. */
  static final class Credential {
    final String id;
    final String rpId;
    final String userHandle;
    final PasskeyAlgorithm algorithm;
    final KeyPair pair;
    long signCount;

    Credential(
        String id, String rpId, String userHandle, PasskeyAlgorithm algorithm, KeyPair pair) {
      this.id = id;
      this.rpId = rpId;
      this.userHandle = userHandle;
      this.algorithm = algorithm;
      this.pair = pair;
    }
  }

  final List<Credential> credentials = new ArrayList<>();
  String origin = "https://login.example.com";
  boolean userVerification = true;
  boolean multiDevice = true;
  boolean counting = false;
  Set<PasskeyAlgorithm> supported =
      Set.of(PasskeyAlgorithm.ES256, PasskeyAlgorithm.EDDSA, PasskeyAlgorithm.RS256);
  String clientDataExtra = "";

  private static final SecureRandom RANDOM = new SecureRandom();

  PasskeyRegistrationResponse register(PasskeyRegistrationOptions options)
      throws GeneralSecurityException {
    PasskeyAlgorithm algorithm = null;
    for (PasskeyAlgorithm candidate : options.algorithms()) {
      if (supported.contains(candidate)) {
        algorithm = candidate;
        break;
      }
    }
    if (algorithm == null) {
      throw new IllegalStateException("no supported algorithm");
    }
    byte[] rawId = new byte[16];
    RANDOM.nextBytes(rawId);
    String id = Crypto.base64urlEncode(rawId);
    KeyPair pair = generate(algorithm);
    Credential credential =
        new Credential(id, options.rpId(), options.userHandle(), algorithm, pair);
    if (counting) {
      credential.signCount = 1;
    }
    credentials.add(credential);
    byte[] tail = attestedTail(rawId, cose(algorithm, pair));
    byte[] authData = authData(options.rpId(), flags() | FLAG_AT, credential.signCount, tail);
    Map<Object, Object> attestation = new LinkedHashMap<>();
    attestation.put("fmt", "none");
    attestation.put("attStmt", Map.of());
    attestation.put("authData", authData);
    return new PasskeyRegistrationResponse(
        id,
        id,
        "public-key",
        clientData("webauthn.create", options.challenge()),
        Crypto.base64urlEncode(CborEncoder.encode(attestation)),
        List.of("internal", "hybrid"),
        "platform");
  }

  PasskeyAuthenticationResponse authenticate(PasskeyAuthenticationOptions options)
      throws GeneralSecurityException {
    return authenticate(options, null);
  }

  PasskeyAuthenticationResponse authenticate(
      PasskeyAuthenticationOptions options, @Nullable Credential chosen)
      throws GeneralSecurityException {
    Credential credential = chosen == null ? pick(options) : chosen;
    if (counting) {
      credential.signCount++;
    }
    byte[] authData = authData(credential.rpId, flags(), credential.signCount, new byte[0]);
    String clientData = clientData("webauthn.get", options.challenge());
    byte[] clientBytes = Crypto.base64urlDecode(clientData);
    byte[] signed = Arrays.copyOf(authData, authData.length + 32);
    System.arraycopy(sha256(clientBytes), 0, signed, authData.length, 32);
    byte[] signature = sign(credential, signed);
    return new PasskeyAuthenticationResponse(
        credential.id,
        credential.id,
        "public-key",
        clientData,
        Crypto.base64urlEncode(authData),
        Crypto.base64urlEncode(signature),
        new PasskeyAuthenticationResponse.UserHandle.Present(credential.userHandle),
        "platform");
  }

  private Credential pick(PasskeyAuthenticationOptions options) {
    List<String> allowed =
        options
            .allowed()
            .map(list -> list.stream().map(PasskeyCredentialDescriptor::id).toList())
            .orElse(null);
    for (Credential credential : credentials) {
      if (credential.rpId.equals(options.rpId())
          && (allowed == null || allowed.contains(credential.id))) {
        return credential;
      }
    }
    throw new IllegalStateException("no credential for " + options.rpId());
  }

  private int flags() {
    int flags = FLAG_UP;
    if (userVerification) {
      flags |= FLAG_UV;
    }
    if (multiDevice) {
      flags |= FLAG_BE | FLAG_BS;
    }
    return flags;
  }

  String clientData(String type, String challenge) {
    String json =
        "{\"type\":\""
            + type
            + "\",\"challenge\":\""
            + challenge
            + "\",\"origin\":\""
            + origin
            + "\""
            + clientDataExtra
            + "}";
    return Crypto.base64urlEncode(json.getBytes(StandardCharsets.UTF_8));
  }

  static byte[] sign(Credential credential, byte[] message) throws GeneralSecurityException {
    Signature signer =
        Signature.getInstance(
            switch (credential.algorithm) {
              case ES256 -> "SHA256withECDSA";
              case RS256 -> "SHA256withRSA";
              case EDDSA -> "Ed25519";
              case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "ML-DSA";
            });
    signer.initSign(credential.pair.getPrivate());
    signer.update(message);
    return signer.sign();
  }

  static KeyPair generate(PasskeyAlgorithm algorithm) throws GeneralSecurityException {
    return switch (algorithm) {
      case ES256 -> {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        yield generator.generateKeyPair();
      }
      case EDDSA -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      case RS256 -> {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        yield generator.generateKeyPair();
      }
      case ML_DSA_44, ML_DSA_65, ML_DSA_87 ->
          KeyPairGenerator.getInstance(algorithm.value()).generateKeyPair();
    };
  }

  static byte[] cose(PasskeyAlgorithm algorithm, KeyPair pair) {
    Map<Object, Object> cose = new LinkedHashMap<>();
    switch (algorithm) {
      case ES256 -> {
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        cose.put(1, 2);
        cose.put(3, -7);
        cose.put(-1, 1);
        cose.put(-2, fixed(pub.getW().getAffineX(), 32));
        cose.put(-3, fixed(pub.getW().getAffineY(), 32));
      }
      case EDDSA -> {
        byte[] spki = pair.getPublic().getEncoded();
        cose.put(1, 1);
        cose.put(3, -8);
        cose.put(-1, 6);
        cose.put(-2, Arrays.copyOfRange(spki, spki.length - 32, spki.length));
      }
      case RS256 -> {
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        cose.put(1, 3);
        cose.put(3, -257);
        cose.put(-1, unsigned(pub.getModulus()));
        cose.put(-2, unsigned(pub.getPublicExponent()));
      }
      case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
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
    return CborEncoder.encode(cose);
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
}

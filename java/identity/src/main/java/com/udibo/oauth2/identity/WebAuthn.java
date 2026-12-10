package com.udibo.oauth2.identity;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * The relying-party side of WebAuthn Level 3 (sections 7.1 and 7.2), with attestation never
 * requested: client data, authenticator data, COSE keys and the assertion signature. Each step
 * matches what {@code @simplewebauthn/server} 14.0.3 checks for the TypeScript service, except
 * where the root PORTING.md lists a stricter rule. Every failure is an {@link Invalid}: the service
 * reports it without saying which step failed.
 */
final class WebAuthn {
  /** The longest base64url field read, in characters, before decoding. */
  static final int MAX_FIELD_CHARS = 64 * 1024;

  /** The longest credential id accepted at registration (WebAuthn L3 caps it). */
  static final int MAX_CREDENTIAL_ID_BYTES = 1023;

  /** The most transports stored. */
  static final int MAX_TRANSPORTS = 8;

  private static final int MAX_TRANSPORT_BYTES = 32;
  private static final int MAX_RSA_BITS = 8192;

  static final int FLAG_UP = 1;
  static final int FLAG_UV = 1 << 2;
  static final int FLAG_BE = 1 << 3;
  static final int FLAG_BS = 1 << 4;
  static final int FLAG_AT = 1 << 6;
  static final int FLAG_ED = 1 << 7;

  private static final byte[] ED25519_SPKI_PREFIX =
      HexFormat.of().parseHex("302a300506032b6570032100");

  private WebAuthn() {}

  /** A response failed verification. Deliberately carries nothing. */
  static final class Invalid extends Exception {
    private static final long serialVersionUID = 1L;

    Invalid() {
      super("invalid WebAuthn response", null, false, false);
    }
  }

  /**
   * What the ceremony expects of a response.
   *
   * @param challenge the base64url challenge issued
   * @param origins the allowed origins
   * @param topOrigins the allowed top origins for a cross-origin ceremony
   * @param rpId the RP ID
   */
  record Expected(String challenge, List<String> origins, List<String> topOrigins, String rpId) {}

  /**
   * A registration that verified.
   *
   * @param credentialId the credential id, base64url
   * @param publicKey the COSE key
   * @param signCount the counter
   * @param transports the transports kept
   * @param aaguid the AAGUID as a UUID
   * @param multiDevice the backup-eligible flag
   * @param backedUp the backed-up flag
   * @param userVerified the UV flag
   */
  @SuppressWarnings("ArrayRecordComponent")
  record VerifiedRegistration(
      String credentialId,
      byte[] publicKey,
      long signCount,
      List<String> transports,
      String aaguid,
      boolean multiDevice,
      boolean backedUp,
      boolean userVerified) {}

  /**
   * An assertion that verified.
   *
   * @param signCount the counter
   * @param multiDevice the backup-eligible flag
   * @param backedUp the backed-up flag
   * @param userVerified the UV flag
   */
  record VerifiedAssertion(
      long signCount, boolean multiDevice, boolean backedUp, boolean userVerified) {}

  /**
   * The credential data a registration's authenticator data carries.
   *
   * @param aaguid the 16-byte AAGUID
   * @param credentialId the credential id
   * @param publicKey the COSE key bytes as encoded
   */
  @SuppressWarnings("ArrayRecordComponent")
  record AttestedCredential(byte[] aaguid, byte[] credentialId, byte[] publicKey) {}

  /**
   * Authenticator data, parsed.
   *
   * @param rpIdHash the 32-byte RP ID hash
   * @param flags the flags byte
   * @param signCount the counter
   * @param attested the attested credential data, or {@code null}
   */
  @SuppressWarnings("ArrayRecordComponent")
  record AuthenticatorData(
      byte[] rpIdHash, int flags, long signCount, @Nullable AttestedCredential attested) {
    boolean has(int flag) {
      return (flags & flag) != 0;
    }

    /** {@code parseBackupFlags}: backed up but not backup-eligible is impossible. */
    boolean[] backup() throws Invalid {
      boolean eligible = has(FLAG_BE);
      boolean backedUp = has(FLAG_BS);
      if (backedUp && !eligible) {
        throw new Invalid();
      }
      return new boolean[] {eligible, backedUp};
    }
  }

  /**
   * The fields of a registration response the verifier reads.
   *
   * @param id the credential id
   * @param rawId the raw id, base64url
   * @param type the credential type
   * @param clientDataJson the client data, base64url
   * @param attestationObject the attestation object, base64url
   * @param transports the reported transports
   */
  record RegistrationInput(
      String id,
      String rawId,
      String type,
      String clientDataJson,
      String attestationObject,
      List<String> transports) {}

  /**
   * The fields of an authentication response the verifier reads.
   *
   * @param id the credential id
   * @param rawId the raw id, base64url
   * @param type the credential type
   * @param clientDataJson the client data, base64url
   * @param authenticatorData the authenticator data, base64url
   * @param signature the signature, base64url
   */
  record AssertionInput(
      String id,
      String rawId,
      String type,
      String clientDataJson,
      String authenticatorData,
      String signature) {}

  /** A COSE key, read and imported. */
  record CoseKey(PasskeyAlgorithm algorithm, PublicKey key) {}

  /**
   * Parses authenticator data the way SimpleWebAuthn's {@code parseAuthenticatorData} does: the
   * credential public key and the extensions must be minimally encoded CBOR, so the bytes read are
   * what re-encoding gives, and nothing may follow them.
   */
  static AuthenticatorData parseAuthenticatorData(byte[] bytes) throws Invalid {
    if (bytes.length < 37) {
      throw new Invalid();
    }
    byte[] rpIdHash = Arrays.copyOfRange(bytes, 0, 32);
    int flags = bytes[32] & 0xFF;
    long signCount =
        ((long) (bytes[33] & 0xFF) << 24)
            | ((bytes[34] & 0xFF) << 16)
            | ((bytes[35] & 0xFF) << 8)
            | (bytes[36] & 0xFF);
    int position = 37;
    AttestedCredential attested = null;
    try {
      if ((flags & FLAG_AT) != 0) {
        if (bytes.length - position < 18) {
          throw new Invalid();
        }
        byte[] aaguid = Arrays.copyOfRange(bytes, position, position + 16);
        int length = ((bytes[position + 16] & 0xFF) << 8) | (bytes[position + 17] & 0xFF);
        int idStart = position + 18;
        if (bytes.length - idStart < length) {
          throw new Invalid();
        }
        byte[] credentialId = Arrays.copyOfRange(bytes, idStart, idStart + length);
        int keyStart = idStart + length;
        Cbor.Read key = Cbor.decodeFirst(bytes, keyStart, true);
        attested =
            new AttestedCredential(
                aaguid, credentialId, Arrays.copyOfRange(bytes, keyStart, key.end()));
        position = key.end();
      }
      if ((flags & FLAG_ED) != 0) {
        Cbor.Read extensions = Cbor.decodeFirst(bytes, position, true);
        if (!(extensions.item() instanceof Cbor.MapItem)) {
          throw new Invalid();
        }
        position = extensions.end();
      }
    } catch (Cbor.CborException e) {
      throw new Invalid();
    }
    if (position != bytes.length) {
      throw new Invalid();
    }
    return new AuthenticatorData(rpIdHash, flags, signCount, attested);
  }

  static byte[] decodeField(String value) throws Invalid {
    if (value.length() > MAX_FIELD_CHARS) {
      throw new Invalid();
    }
    try {
      return Crypto.base64urlDecode(value);
    } catch (IllegalArgumentException e) {
      throw new Invalid();
    }
  }

  /** Whether {@code value} is canonical unpadded base64url: what decoding and encoding gives. */
  static boolean isCanonicalBase64url(String value) {
    try {
      return Crypto.base64urlEncode(Crypto.base64urlDecode(value)).equals(value);
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  /** JavaScript truthiness of a parsed JSON value. */
  static boolean truthy(@Nullable Object value) {
    return switch (value) {
      case null -> false;
      case Boolean b -> b;
      case Long n -> n != 0;
      case BigInteger n -> n.signum() != 0;
      case BigDecimal n -> n.signum() != 0;
      case String s -> !s.isEmpty();
      default -> true;
    };
  }

  enum Ceremony {
    CREATE("webauthn.create"),
    GET("webauthn.get");

    final String type;

    Ceremony(String type) {
      this.type = type;
    }

    /** The token-binding statuses SimpleWebAuthn accepts, spelled differently per ceremony. */
    boolean acceptsTokenBinding(String status) {
      return switch (status) {
        case "present", "supported" -> true;
        case "not-supported" -> this == CREATE;
        case "notSupported" -> this == GET;
        default -> false;
      };
    }
  }

  /** Whether any string in a parsed JSON value, member names included, holds a lone surrogate. */
  static boolean hasLoneSurrogate(@Nullable Object value) {
    if (value instanceof String text) {
      for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (Character.isHighSurrogate(c)) {
          if (i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1))) {
            return true;
          }
          i++;
        } else if (Character.isLowSurrogate(c)) {
          return true;
        }
      }
      return false;
    }
    if (value instanceof Map<?, ?> map) {
      for (Map.Entry<?, ?> entry : map.entrySet()) {
        if (hasLoneSurrogate(entry.getKey()) || hasLoneSurrogate(entry.getValue())) {
          return true;
        }
      }
      return false;
    }
    if (value instanceof List<?> list) {
      for (Object item : list) {
        if (hasLoneSurrogate(item)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Checks {@code clientDataJSON}, which must be a JSON object, and answers its raw bytes for
   * hashing. A repeated member, a byte-order mark and invalid UTF-8 are refused (stricter than
   * {@code JSON.parse}).
   */
  static byte[] checkClientData(String encoded, Ceremony ceremony, Expected expected)
      throws Invalid {
    byte[] bytes = decodeField(encoded);
    if (bytes.length >= 3
        && (bytes[0] & 0xFF) == 0xEF
        && (bytes[1] & 0xFF) == 0xBB
        && (bytes[2] & 0xFF) == 0xBF) {
      throw new Invalid();
    }
    Map<String, @Nullable Object> data;
    try {
      data = Json.parseObject(bytes);
    } catch (IllegalArgumentException e) {
      throw new Invalid();
    }
    // A lone surrogate reads differently in each parser, so no client data may hold one.
    if (hasLoneSurrogate(data)) {
      throw new Invalid();
    }
    if (!ceremony.type.equals(data.get("type"))
        || !expected.challenge().equals(data.get("challenge"))) {
      throw new Invalid();
    }
    Object crossOrigin = data.get("crossOrigin");
    Object topOrigin = data.get("topOrigin");
    if ((truthy(crossOrigin) || truthy(topOrigin))
        && !(truthy(crossOrigin)
            && topOrigin instanceof String top
            && expected.topOrigins().contains(top))) {
      throw new Invalid();
    }
    if (!(data.get("origin") instanceof String origin) || !expected.origins().contains(origin)) {
      throw new Invalid();
    }
    Object tokenBinding = data.get("tokenBinding");
    if (truthy(tokenBinding)) {
      if (!(tokenBinding instanceof Map<?, ?> binding)
          || !(binding.get("status") instanceof String status)
          || !ceremony.acceptsTokenBinding(status)) {
        throw new Invalid();
      }
    }
    return bytes;
  }

  private static byte[] sha256(byte[] bytes) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(bytes);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  private static void checkRpIdHash(AuthenticatorData data, String rpId) throws Invalid {
    if (!MessageDigest.isEqual(data.rpIdHash(), sha256(rpId.getBytes(StandardCharsets.UTF_8)))) {
      throw new Invalid();
    }
  }

  static String formatAaguid(byte[] bytes) {
    String hex = HexFormat.of().formatHex(bytes);
    return hex.substring(0, 8)
        + "-"
        + hex.substring(8, 12)
        + "-"
        + hex.substring(12, 16)
        + "-"
        + hex.substring(16, 20)
        + "-"
        + hex.substring(20, 32);
  }

  private static void credentialTypeAndId(String id, String rawId, String type) throws Invalid {
    if (id.isEmpty() || !id.equals(rawId) || !type.equals("public-key")) {
      throw new Invalid();
    }
  }

  /**
   * Verifies a registration response (WebAuthn L3 7.1) with attestation ignored, and the credential
   * key's algorithm checked against {@code allowed}.
   */
  static VerifiedRegistration verifyRegistration(
      RegistrationInput input, Expected expected, List<PasskeyAlgorithm> allowed) throws Invalid {
    byte[] attestationBytes = decodeField(input.attestationObject());
    Cbor attestation;
    try {
      attestation = Cbor.decode(attestationBytes, false);
    } catch (Cbor.CborException e) {
      throw new Invalid();
    }
    if (!(Cbor.get(attestation, "fmt") instanceof Cbor.Text)
        || !(Cbor.get(attestation, "attStmt") instanceof Cbor.MapItem)
        || !(Cbor.get(attestation, "authData") instanceof Cbor.Bytes authData)) {
      throw new Invalid();
    }
    credentialTypeAndId(input.id(), input.rawId(), input.type());
    checkClientData(input.clientDataJson(), Ceremony.CREATE, expected);
    AuthenticatorData data = parseAuthenticatorData(authData.value());
    checkRpIdHash(data, expected.rpId());
    if (!data.has(FLAG_UP)) {
      throw new Invalid();
    }
    AttestedCredential attested = data.attested();
    if (attested == null
        || attested.credentialId().length == 0
        || attested.credentialId().length > MAX_CREDENTIAL_ID_BYTES) {
      throw new Invalid();
    }
    String credentialId = Crypto.base64urlEncode(attested.credentialId());
    if (!input.id().equals(credentialId)) {
      throw new Invalid();
    }
    PasskeyAlgorithm algorithm = readCoseKey(attested.publicKey()).algorithm();
    if (!allowed.contains(algorithm)) {
      throw new Invalid();
    }
    boolean[] backup = data.backup();
    List<String> transports = new ArrayList<>();
    for (String transport : input.transports()) {
      if (transports.size() == MAX_TRANSPORTS) {
        break;
      }
      if (!transport.isEmpty() && transport.length() <= MAX_TRANSPORT_BYTES) {
        transports.add(transport);
      }
    }
    return new VerifiedRegistration(
        credentialId,
        attested.publicKey(),
        data.signCount(),
        List.copyOf(transports),
        formatAaguid(attested.aaguid()),
        backup[0],
        backup[1],
        data.has(FLAG_UV));
  }

  /**
   * Verifies an assertion (WebAuthn L3 7.2) against a stored COSE key. The sign count and
   * backup-eligibility rules are the caller's.
   */
  static VerifiedAssertion verifyAssertion(
      AssertionInput input, Expected expected, byte[] storedPublicKey) throws Invalid {
    credentialTypeAndId(input.id(), input.rawId(), input.type());
    byte[] clientData = checkClientData(input.clientDataJson(), Ceremony.GET, expected);
    byte[] authData = decodeField(input.authenticatorData());
    byte[] signature = decodeField(input.signature());
    AuthenticatorData data = parseAuthenticatorData(authData);
    checkRpIdHash(data, expected.rpId());
    if (!data.has(FLAG_UP)) {
      throw new Invalid();
    }
    CoseKey key = readCoseKey(storedPublicKey);
    boolean[] backup = data.backup();
    byte[] raw = key.algorithm() == PasskeyAlgorithm.ES256 ? derToRaw(signature) : signature;
    byte[] signed = Arrays.copyOf(authData, authData.length + 32);
    System.arraycopy(sha256(clientData), 0, signed, authData.length, 32);
    if (!verify(key, signed, raw)) {
      throw new Invalid();
    }
    return new VerifiedAssertion(data.signCount(), backup[0], backup[1], data.has(FLAG_UV));
  }

  static boolean verify(CoseKey key, byte[] message, byte[] signature) {
    String javaAlgorithm =
        switch (key.algorithm()) {
          case ES256 -> "SHA256withECDSAinP1363Format";
          case RS256 -> "SHA256withRSA";
          case EDDSA -> "Ed25519";
          case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "ML-DSA";
        };
    try {
      Signature verifier = Signature.getInstance(javaAlgorithm);
      verifier.initVerify(key.key());
      verifier.update(message);
      return verifier.verify(signature);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      return false;
    }
  }

  private static byte[] exactBytes(@Nullable Cbor value, int length) throws Invalid {
    if (value instanceof Cbor.Bytes bytes && bytes.value().length == length) {
      return bytes.value();
    }
    throw new Invalid();
  }

  private static byte[] anyBytes(@Nullable Cbor value) throws Invalid {
    if (value instanceof Cbor.Bytes bytes && bytes.value().length > 0) {
      return bytes.value();
    }
    throw new Invalid();
  }

  private static boolean intIs(@Nullable Cbor value, long expected) {
    Long n = Cbor.asLong(value);
    return n != null && n == expected;
  }

  /**
   * Reads a stored COSE key: minimally encoded, its {@code alg} one of the six passkey algorithms,
   * and its key type, curve and sizes those of that algorithm, imported for verification. An RSA
   * modulus must be 2048 to 8192 bits.
   */
  static CoseKey readCoseKey(byte[] bytes) throws Invalid {
    Cbor key;
    try {
      key = Cbor.decode(bytes, true);
    } catch (Cbor.CborException e) {
      throw new Invalid();
    }
    Long alg = Cbor.asLong(Cbor.get(key, 3));
    PasskeyAlgorithm algorithm = alg == null ? null : PasskeyAlgorithm.fromCoseId(alg).orElse(null);
    if (algorithm == null) {
      throw new Invalid();
    }
    Cbor kty = Cbor.get(key, 1);
    try {
      PublicKey publicKey =
          switch (algorithm) {
            case ES256 -> {
              if (!intIs(kty, 2) || !intIs(Cbor.get(key, -1), 1)) {
                throw new Invalid();
              }
              Map<String, Object> jwk = new LinkedHashMap<>();
              jwk.put("kty", "EC");
              jwk.put("crv", "P-256");
              jwk.put("x", Crypto.base64urlEncode(exactBytes(Cbor.get(key, -2), 32)));
              jwk.put("y", Crypto.base64urlEncode(exactBytes(Cbor.get(key, -3), 32)));
              yield imported(jwk);
            }
            case EDDSA -> {
              if (!intIs(kty, 1) || !intIs(Cbor.get(key, -1), 6)) {
                throw new Invalid();
              }
              byte[] x = exactBytes(Cbor.get(key, -2), 32);
              byte[] spki = Arrays.copyOf(ED25519_SPKI_PREFIX, ED25519_SPKI_PREFIX.length + 32);
              System.arraycopy(x, 0, spki, ED25519_SPKI_PREFIX.length, 32);
              yield KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            }
            case RS256 -> {
              if (!intIs(kty, 3)) {
                throw new Invalid();
              }
              Map<String, Object> jwk = new LinkedHashMap<>();
              jwk.put("kty", "RSA");
              jwk.put("alg", "RS256");
              jwk.put("n", Crypto.base64urlEncode(anyBytes(Cbor.get(key, -1))));
              jwk.put("e", Crypto.base64urlEncode(anyBytes(Cbor.get(key, -2))));
              PublicKey rsa = imported(jwk);
              if (!(rsa instanceof RSAPublicKey rsaKey)
                  || rsaKey.getModulus().bitLength() > MAX_RSA_BITS) {
                throw new Invalid();
              }
              yield rsa;
            }
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
              if (!intIs(kty, 7)) {
                throw new Invalid();
              }
              int size =
                  switch (algorithm) {
                    case ML_DSA_44 -> 1312;
                    case ML_DSA_65 -> 1952;
                    default -> 2592;
                  };
              Map<String, Object> jwk = new LinkedHashMap<>();
              jwk.put("kty", "AKP");
              jwk.put("alg", algorithm.value());
              jwk.put("pub", Crypto.base64urlEncode(exactBytes(Cbor.get(key, -1), size)));
              yield imported(jwk);
            }
          };
      return new CoseKey(algorithm, publicKey);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new Invalid();
    }
  }

  private static PublicKey imported(Map<String, Object> jwk) throws Invalid {
    if (Jwk.importPublic(jwk).key() instanceof PublicKey key) {
      return key;
    }
    throw new Invalid();
  }

  /**
   * Converts an ASN.1 DER ECDSA P-256 signature to {@code r || s}. Strict DER: short-form lengths
   * only (a P-256 signature never needs more), no trailing bytes, positive minimal integers of at
   * most 33 bytes.
   */
  static byte[] derToRaw(byte[] der) throws Invalid {
    if (der.length < 2 || (der[0] & 0xFF) != 0x30) {
      throw new Invalid();
    }
    int length = der[1] & 0xFF;
    if (length >= 0x80 || length != der.length - 2) {
      throw new Invalid();
    }
    int[] position = {2};
    byte[] r = derInteger(der, position);
    byte[] s = derInteger(der, position);
    if (position[0] != der.length) {
      throw new Invalid();
    }
    byte[] raw = new byte[64];
    System.arraycopy(r, 0, raw, 32 - r.length, r.length);
    System.arraycopy(s, 0, raw, 64 - s.length, s.length);
    return raw;
  }

  private static byte[] derInteger(byte[] der, int[] position) throws Invalid {
    int at = position[0];
    if (der.length - at < 2 || (der[at] & 0xFF) != 0x02) {
      throw new Invalid();
    }
    int length = der[at + 1] & 0xFF;
    if (length == 0 || length > 33 || der.length - at - 2 < length) {
      throw new Invalid();
    }
    byte[] value = Arrays.copyOfRange(der, at + 2, at + 2 + length);
    position[0] = at + 2 + length;
    if ((value[0] & 0x80) != 0) {
      throw new Invalid();
    }
    byte[] magnitude = value;
    if (value[0] == 0) {
      magnitude = Arrays.copyOfRange(value, 1, value.length);
      if (magnitude.length > 0 && (magnitude[0] & 0x80) == 0) {
        throw new Invalid();
      }
    }
    if (magnitude.length > 32) {
      throw new Invalid();
    }
    return magnitude;
  }
}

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
import java.security.PrivateKey;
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
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A software WebAuthn authenticator for tests: {@link #register} answers {@code
 * PasskeyService.startRegistration} options and {@link #authenticate} answers {@code
 * startAuthentication} options with real, signed responses, the way a browser and a platform
 * authenticator would. Keys are P-256 (ES256) unless the builder says otherwise, and the
 * attestation format is {@code none}.
 *
 * <pre>{@code
 * TestPasskeyAuthenticator authenticator =
 *     TestPasskeyAuthenticator.builder("https://login.example.com").build();
 * PasskeyRegistrationResponse response = authenticator.register(ceremony.options());
 * }</pre>
 *
 * <p>The port of TypeScript's {@code TestPasskeyAuthenticator}. It also creates RS256 passkeys,
 * which Java's {@link PasskeyAlgorithm} lists; ML-DSA needs JDK 24 or later.
 */
public final class TestPasskeyAuthenticator {
  private static final int FLAG_UP = 0x01;
  private static final int FLAG_UV = 0x04;
  private static final int FLAG_BE = 0x08;
  private static final int FLAG_BS = 0x10;
  private static final int FLAG_AT = 0x40;
  private static final SecureRandom RANDOM = new SecureRandom();

  /**
   * A credential the authenticator holds.
   *
   * @param credentialId the credential id, base64url
   * @param rpId the RP ID it was created for
   * @param userHandle the user handle, base64url
   * @param signCount the current signature counter
   * @param algorithm the algorithm the credential signs with
   */
  public record Credential(
      String credentialId,
      String rpId,
      String userHandle,
      long signCount,
      PasskeyAlgorithm algorithm) {}

  private static final class Held {
    final String credentialId;
    final String rpId;
    final String userHandle;
    final PasskeyAlgorithm algorithm;
    final PrivateKey privateKey;
    long signCount;

    Held(
        String credentialId,
        String rpId,
        String userHandle,
        PasskeyAlgorithm algorithm,
        PrivateKey privateKey,
        long signCount) {
      this.credentialId = credentialId;
      this.rpId = rpId;
      this.userHandle = userHandle;
      this.algorithm = algorithm;
      this.privateKey = privateKey;
      this.signCount = signCount;
    }
  }

  /**
   * An attestation statement to send instead of {@code none}.
   *
   * @param format the attestation format, such as {@code packed}
   * @param statement the {@code attStmt} map; values may be integers, strings, byte arrays, lists
   *     and maps
   */
  public record Attestation(String format, Map<String, Object> statement) {
    /**
     * Checks the fields.
     *
     * @param format the attestation format
     * @param statement the statement
     */
    public Attestation {
      Objects.requireNonNull(format, "format");
      statement = Map.copyOf(statement);
    }
  }

  /** Per-call overrides for {@link #register(PasskeyRegistrationOptions, RegisterOptions)}. */
  public static final class RegisterOptions {
    private @Nullable String origin;
    private @Nullable PasskeyAlgorithm algorithm;
    private @Nullable Long coseAlgorithm;
    private @Nullable Attestation attestation;
    private @Nullable String topOrigin;
    private @Nullable Boolean crossOrigin;

    private RegisterOptions() {}

    /**
     * No overrides.
     *
     * @return options to customize
     */
    public static RegisterOptions defaults() {
      return new RegisterOptions();
    }

    /**
     * Report this origin instead of the authenticator's, as a phishing page would.
     *
     * @param value the origin
     * @return these options
     */
    public RegisterOptions origin(String value) {
      origin = value;
      return this;
    }

    /**
     * Create the passkey with this algorithm even when the relying party did not ask for it, as a
     * misbehaving client could.
     *
     * @param value the algorithm
     * @return these options
     */
    public RegisterOptions algorithm(PasskeyAlgorithm value) {
      algorithm = value;
      return this;
    }

    /**
     * Declare this COSE algorithm id in the public key instead of the key's real one, as a
     * malformed or hostile client could.
     *
     * @param value the COSE algorithm id
     * @return these options
     */
    public RegisterOptions coseAlgorithm(long value) {
      coseAlgorithm = value;
      return this;
    }

    /**
     * Send this attestation statement instead of {@code none}.
     *
     * @param value the attestation
     * @return these options
     */
    public RegisterOptions attestation(Attestation value) {
      attestation = value;
      return this;
    }

    /**
     * Report a cross-origin ceremony run in an iframe under this top-level origin.
     *
     * @param value the top-level origin
     * @return these options
     */
    public RegisterOptions topOrigin(String value) {
      topOrigin = value;
      return this;
    }

    /**
     * Report this {@code crossOrigin} value instead of the one {@code topOrigin} implies.
     *
     * @param value the value
     * @return these options
     */
    public RegisterOptions crossOrigin(boolean value) {
      crossOrigin = value;
      return this;
    }
  }

  /**
   * Per-call overrides for {@link #authenticate(PasskeyAuthenticationOptions,
   * AuthenticateOptions)}.
   */
  public static final class AuthenticateOptions {
    private @Nullable String credentialId;
    private @Nullable String origin;
    private @Nullable Boolean userVerified;
    private @Nullable String topOrigin;
    private @Nullable Boolean crossOrigin;
    private @Nullable Long signCount;
    private @Nullable Boolean synced;

    private AuthenticateOptions() {}

    /**
     * No overrides.
     *
     * @return options to customize
     */
    public static AuthenticateOptions defaults() {
      return new AuthenticateOptions();
    }

    /**
     * Use this credential instead of the first one the options allow.
     *
     * @param value the credential id, base64url
     * @return these options
     */
    public AuthenticateOptions credentialId(String value) {
      credentialId = value;
      return this;
    }

    /**
     * Report this origin instead of the authenticator's, as a phishing page would.
     *
     * @param value the origin
     * @return these options
     */
    public AuthenticateOptions origin(String value) {
      origin = value;
      return this;
    }

    /**
     * Override the UV flag for this assertion.
     *
     * @param value whether the person was verified
     * @return these options
     */
    public AuthenticateOptions userVerified(boolean value) {
      userVerified = value;
      return this;
    }

    /**
     * Report a cross-origin ceremony run in an iframe under this top-level origin.
     *
     * @param value the top-level origin
     * @return these options
     */
    public AuthenticateOptions topOrigin(String value) {
      topOrigin = value;
      return this;
    }

    /**
     * Report this {@code crossOrigin} value instead of the one {@code topOrigin} implies.
     *
     * @param value the value
     * @return these options
     */
    public AuthenticateOptions crossOrigin(boolean value) {
      crossOrigin = value;
      return this;
    }

    /**
     * Report this sign count instead of the next one.
     *
     * @param value the sign count
     * @return these options
     */
    public AuthenticateOptions signCount(long value) {
      signCount = value;
      return this;
    }

    /**
     * Report the passkey as synced (backup-eligible and backed up) or not for this assertion.
     *
     * @param value whether the passkey is synced
     * @return these options
     */
    public AuthenticateOptions synced(boolean value) {
      synced = value;
      return this;
    }
  }

  /** Builds a {@link TestPasskeyAuthenticator}. */
  public static final class Builder {
    private final String origin;
    private List<PasskeyAlgorithm> algorithms = List.of(PasskeyAlgorithm.ES256);
    private boolean userVerified = true;
    private boolean synced = true;
    private boolean countSignatures;

    private Builder(String origin) {
      this.origin = Objects.requireNonNull(origin, "origin");
    }

    /**
     * The algorithms the authenticator can create passkeys with. Like a real authenticator, it uses
     * the first of the relying party's algorithms it supports. Defaults to ES256.
     *
     * @param values the algorithms
     * @return this builder
     */
    public Builder algorithms(PasskeyAlgorithm... values) {
      algorithms = List.of(values);
      return this;
    }

    /**
     * Whether the authenticator verifies the person (the UV flag). Defaults to {@code true}.
     *
     * @param value whether to set UV
     * @return this builder
     */
    public Builder userVerified(boolean value) {
      userVerified = value;
      return this;
    }

    /**
     * Whether passkeys are synced (backup-eligible and backed up), like a password manager's.
     * Defaults to {@code true}; {@code false} behaves like a security key.
     *
     * @param value whether passkeys are synced
     * @return this builder
     */
    public Builder synced(boolean value) {
      synced = value;
      return this;
    }

    /**
     * Whether the signature counter increases on each use, like a security key. Defaults to {@code
     * false}: synced passkeys report {@code 0}.
     *
     * @param value whether to count
     * @return this builder
     */
    public Builder countSignatures(boolean value) {
      countSignatures = value;
      return this;
    }

    /**
     * Builds an authenticator with no credentials.
     *
     * @return the authenticator
     */
    public TestPasskeyAuthenticator build() {
      return new TestPasskeyAuthenticator(this);
    }
  }

  private final String origin;
  private final List<PasskeyAlgorithm> algorithms;
  private final boolean userVerified;
  private final boolean synced;
  private final boolean countSignatures;
  private final List<Held> credentials = new ArrayList<>();
  private final ReentrantLock lock = new ReentrantLock();

  private TestPasskeyAuthenticator(Builder builder) {
    origin = builder.origin;
    algorithms = builder.algorithms;
    userVerified = builder.userVerified;
    synced = builder.synced;
    countSignatures = builder.countSignatures;
  }

  /**
   * Starts an authenticator for a simulated browser at {@code origin}, such as {@code
   * https://login.example.com}.
   *
   * @param origin the origin the browser reports
   * @return a builder
   */
  public static Builder builder(String origin) {
    return new Builder(origin);
  }

  /**
   * The credentials created so far.
   *
   * @return a snapshot, oldest first
   */
  public List<Credential> credentials() {
    lock.lock();
    try {
      return credentials.stream()
          .map(held ->
              new Credential(
                  held.credentialId, held.rpId, held.userHandle, held.signCount, held.algorithm))
          .toList();
    } finally {
      lock.unlock();
    }
  }

  /**
   * Creates a credential for the options' RP ID and user, and returns the response {@code
   * navigator.credentials.create()} would.
   *
   * @param options the registration options
   * @return the response
   * @throws IllegalStateException when the authenticator supports none of the options' algorithms
   */
  public PasskeyRegistrationResponse register(PasskeyRegistrationOptions options) {
    return register(options, RegisterOptions.defaults());
  }

  /**
   * Creates a credential with per-call overrides.
   *
   * @param options the registration options
   * @param overrides what to report differently
   * @return the response
   * @throws IllegalStateException when the authenticator supports none of the options' algorithms
   */
  public PasskeyRegistrationResponse register(
      PasskeyRegistrationOptions options, RegisterOptions overrides) {
    PasskeyAlgorithm algorithm =
        overrides.algorithm != null ? overrides.algorithm : choose(options);
    KeyPair pair = generate(algorithm);
    long cose = overrides.coseAlgorithm != null ? overrides.coseAlgorithm : algorithm.coseId();
    byte[] rawId = new byte[16];
    RANDOM.nextBytes(rawId);
    String credentialId = Crypto.base64urlEncode(rawId);
    long signCount = countSignatures ? 1 : 0;
    ByteArrayOutputStream attested = new ByteArrayOutputStream();
    attested.writeBytes(new byte[16]);
    attested.write(rawId.length >> 8);
    attested.write(rawId.length & 0xFF);
    attested.writeBytes(rawId);
    attested.writeBytes(coseKey(algorithm, cose, pair));
    byte[] authenticatorData =
        authenticatorData(options.rpId(), signCount, userVerified, synced, attested.toByteArray());
    String clientData =
        clientData(
            "webauthn.create",
            options.challenge(),
            overrides.origin != null ? overrides.origin : origin,
            overrides.topOrigin,
            overrides.crossOrigin);
    Map<Object, Object> attestation = new LinkedHashMap<>();
    attestation.put("fmt", overrides.attestation == null ? "none" : overrides.attestation.format());
    attestation.put(
        "attStmt", overrides.attestation == null ? Map.of() : overrides.attestation.statement());
    attestation.put("authData", authenticatorData);
    lock.lock();
    try {
      credentials.add(
          new Held(
              credentialId,
              options.rpId(),
              options.userHandle(),
              algorithm,
              pair.getPrivate(),
              signCount));
    } finally {
      lock.unlock();
    }
    return new PasskeyRegistrationResponse(
        credentialId,
        credentialId,
        "public-key",
        clientData,
        Crypto.base64urlEncode(Cbor.encode(attestation)),
        List.of("internal", "hybrid"),
        "platform");
  }

  /**
   * Signs the options' challenge with a held credential and returns the response {@code
   * navigator.credentials.get()} would.
   *
   * @param options the authentication options
   * @return the response
   * @throws IllegalStateException when no held credential matches the options
   */
  public PasskeyAuthenticationResponse authenticate(PasskeyAuthenticationOptions options) {
    return authenticate(options, AuthenticateOptions.defaults());
  }

  /**
   * Signs the options' challenge with per-call overrides.
   *
   * @param options the authentication options
   * @param overrides what to report differently
   * @return the response
   * @throws IllegalStateException when no held credential matches the options
   */
  public PasskeyAuthenticationResponse authenticate(
      PasskeyAuthenticationOptions options, AuthenticateOptions overrides) {
    List<String> allowed =
        options
            .allowed()
            .map(list -> list.stream().map(PasskeyCredentialDescriptor::id).toList())
            .orElse(List.of());
    Held credential = null;
    long signCount;
    lock.lock();
    try {
      for (Held candidate : credentials) {
        boolean matches =
            overrides.credentialId == null
                ? allowed.isEmpty() || allowed.contains(candidate.credentialId)
                : candidate.credentialId.equals(overrides.credentialId);
        if (candidate.rpId.equals(options.rpId()) && matches) {
          credential = candidate;
          break;
        }
      }
      if (credential == null) {
        throw new IllegalStateException("no matching test passkey");
      }
      if (countSignatures) {
        credential.signCount++;
      }
      signCount = credential.signCount;
    } finally {
      lock.unlock();
    }
    byte[] authenticatorData =
        authenticatorData(
            credential.rpId,
            overrides.signCount != null ? overrides.signCount : signCount,
            overrides.userVerified != null ? overrides.userVerified : userVerified,
            overrides.synced != null ? overrides.synced : synced,
            null);
    String clientData =
        clientData(
            "webauthn.get",
            options.challenge(),
            overrides.origin != null ? overrides.origin : origin,
            overrides.topOrigin,
            overrides.crossOrigin);
    byte[] signed = Arrays.copyOf(authenticatorData, authenticatorData.length + 32);
    System.arraycopy(
        sha256(Crypto.base64urlDecode(clientData)), 0, signed, authenticatorData.length, 32);
    return new PasskeyAuthenticationResponse(
        credential.credentialId,
        credential.credentialId,
        "public-key",
        clientData,
        Crypto.base64urlEncode(authenticatorData),
        Crypto.base64urlEncode(sign(credential, signed)),
        new PasskeyAuthenticationResponse.UserHandle.Present(credential.userHandle),
        "platform");
  }

  private PasskeyAlgorithm choose(PasskeyRegistrationOptions options) {
    for (PasskeyAlgorithm requested : options.algorithms()) {
      if (algorithms.contains(requested)) {
        return requested;
      }
    }
    throw new IllegalStateException(
        "the test authenticator supports none of the requested algorithms");
  }

  private static byte[] authenticatorData(
      String rpId, long signCount, boolean verified, boolean synced, byte @Nullable [] attested) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
    out.write(
        FLAG_UP
            | (verified ? FLAG_UV : 0)
            | (synced ? FLAG_BE | FLAG_BS : 0)
            | (attested != null ? FLAG_AT : 0));
    out.write((int) (signCount >> 24));
    out.write((int) (signCount >> 16));
    out.write((int) (signCount >> 8));
    out.write((int) signCount);
    if (attested != null) {
      out.writeBytes(attested);
    }
    return out.toByteArray();
  }

  private static String clientData(
      String type,
      String challenge,
      String origin,
      @Nullable String topOrigin,
      @Nullable Boolean crossOrigin) {
    String json =
        "{\"type\":"
            + quote(type)
            + ",\"challenge\":"
            + quote(challenge)
            + ",\"origin\":"
            + quote(origin)
            + ",\"crossOrigin\":"
            + (crossOrigin != null ? crossOrigin : topOrigin != null)
            + (topOrigin == null ? "" : ",\"topOrigin\":" + quote(topOrigin))
            + "}";
    return Crypto.base64urlEncode(json.getBytes(StandardCharsets.UTF_8));
  }

  /** A JSON string literal, as {@code JSON.stringify} writes it. */
  private static String quote(String text) {
    StringBuilder out = new StringBuilder("\"");
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        default -> {
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
        }
      }
    }
    return out.append('"').toString();
  }

  private static KeyPair generate(PasskeyAlgorithm algorithm) {
    try {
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
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(
          "this JDK cannot create " + algorithm.value() + " keys: " + e.getMessage(), e);
    }
  }

  private static byte[] coseKey(PasskeyAlgorithm algorithm, long declared, KeyPair pair) {
    Map<Object, Object> cose = new LinkedHashMap<>();
    switch (algorithm) {
      case ES256 -> {
        ECPublicKey key = (ECPublicKey) pair.getPublic();
        cose.put(1L, 2L);
        cose.put(3L, declared);
        cose.put(-1L, 1L);
        cose.put(-2L, fixed(key.getW().getAffineX(), 32));
        cose.put(-3L, fixed(key.getW().getAffineY(), 32));
      }
      case EDDSA -> {
        byte[] spki = pair.getPublic().getEncoded();
        cose.put(1L, 1L);
        cose.put(3L, declared);
        cose.put(-1L, 6L);
        cose.put(-2L, Arrays.copyOfRange(spki, spki.length - 32, spki.length));
      }
      case RS256 -> {
        RSAPublicKey key = (RSAPublicKey) pair.getPublic();
        cose.put(1L, 3L);
        cose.put(3L, declared);
        cose.put(-1L, unsigned(key.getModulus()));
        cose.put(-2L, unsigned(key.getPublicExponent()));
      }
      case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
        int size =
            switch (algorithm) {
              case ML_DSA_44 -> 1312;
              case ML_DSA_65 -> 1952;
              default -> 2592;
            };
        byte[] spki = pair.getPublic().getEncoded();
        cose.put(1L, 7L);
        cose.put(3L, declared);
        cose.put(-1L, Arrays.copyOfRange(spki, spki.length - size, spki.length));
      }
    }
    return Cbor.encode(cose);
  }

  private static byte[] sign(Held credential, byte[] message) {
    try {
      Signature signer =
          Signature.getInstance(
              switch (credential.algorithm) {
                case ES256 -> "SHA256withECDSA";
                case RS256 -> "SHA256withRSA";
                case EDDSA -> "Ed25519";
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "ML-DSA";
              });
      signer.initSign(credential.privateKey);
      signer.update(message);
      return signer.sign();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("signing failed: " + e.getClass().getSimpleName(), e);
    }
  }

  private static byte[] fixed(BigInteger n, int size) {
    byte[] bytes = unsigned(n);
    byte[] out = new byte[size];
    System.arraycopy(bytes, 0, out, size - bytes.length, bytes.length);
    return out;
  }

  private static byte[] unsigned(BigInteger n) {
    byte[] bytes = n.toByteArray();
    return bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
  }

  private static byte[] sha256(byte[] bytes) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(bytes);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The CBOR subset the responses need: integers, byte and text strings, lists and maps. */
  private static final class Cbor {
    private Cbor() {}

    static byte[] encode(Object value) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      write(out, value);
      return out.toByteArray();
    }

    private static void head(ByteArrayOutputStream out, int major, long value) {
      int type = major << 5;
      if (value < 24) {
        out.write(type | (int) value);
      } else if (value < 0x100) {
        out.write(type | 24);
        out.write((int) value);
      } else if (value < 0x1_0000) {
        out.write(type | 25);
        out.write((int) (value >> 8));
        out.write((int) value);
      } else {
        out.write(type | 26);
        for (int shift = 24; shift >= 0; shift -= 8) {
          out.write((int) (value >> shift));
        }
      }
    }

    private static void write(ByteArrayOutputStream out, Object value) {
      switch (value) {
        case Integer n -> write(out, (long) n);
        case Long n -> {
          if (n >= 0) {
            head(out, 0, n);
          } else {
            head(out, 1, -1 - n);
          }
        }
        case byte[] bytes -> {
          head(out, 2, bytes.length);
          out.writeBytes(bytes);
        }
        case String text -> {
          byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
          head(out, 3, bytes.length);
          out.writeBytes(bytes);
        }
        case List<?> items -> {
          head(out, 4, items.size());
          for (Object item : items) {
            write(out, item);
          }
        }
        case Map<?, ?> map -> {
          head(out, 5, map.size());
          for (Map.Entry<?, ?> entry : map.entrySet()) {
            write(out, Objects.requireNonNull(entry.getKey()));
            write(out, Objects.requireNonNull(entry.getValue()));
          }
        }
        default ->
            throw new IllegalArgumentException(
                "an attestation statement value must be an integer, string, byte array, list or"
                    + " map");
      }
    }
  }
}

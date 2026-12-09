package com.udibo.oauth2;

import com.udibo.oauth2.internal.Base64Url;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * Verifies DPoP proofs (RFC 9449) for a resource server or token endpoint.
 *
 * <p>A proof is accepted when it is a canonical compact JWS of at most 8 KiB with {@code typ}
 * {@code dpop+jwt}, {@code alg} ES256 and a public P-256 {@code jwk} that verifies it; its {@code
 * htm} and {@code htu} match the request (the {@code htu} compared after normalization, against the
 * deployment's trusted public URL); its {@code jti} is 1 to 256 UTF-16 code units; its {@code iat}
 * is within {@link Builder#maxAge} in the past and {@link Builder#maxFuture} ahead; its {@code ath}
 * matches a presented access token; its key matches a token's bound thumbprint; the nonce policy,
 * when there is one, accepts its {@code nonce}; and the replay store spends its key and {@code
 * jti}. A refusal is {@code invalid_dpop_proof}, or {@code use_dpop_nonce} with a {@code
 * DPoP-Nonce} header when the nonce policy wants a fresh nonce.
 */
public final class DpopVerifier {
  /** The algorithms accepted for proof keys. */
  public static final java.util.Set<String> SIGNING_ALGORITHMS = java.util.Set.of("ES256");

  /** Default oldest accepted proof, sixty seconds. */
  public static final Duration DEFAULT_MAX_AGE = Duration.ofSeconds(60);

  /** Default furthest accepted clock lead, five seconds. */
  public static final Duration DEFAULT_MAX_FUTURE = Duration.ofSeconds(5);

  /** How long a spent proof is remembered past its window. */
  static final Duration REPLAY_MARGIN = Duration.ofSeconds(60);

  static final int MAX_PROOF_LENGTH = 8 * 1024;
  static final int MAX_JTI_LENGTH = 256;

  private static final List<String> PRIVATE_MEMBERS =
      List.of("d", "p", "q", "dp", "dq", "qi", "k", "oth");

  /** Decides whether a proof's nonce is acceptable. */
  @FunctionalInterface
  public interface NoncePolicy {
    /**
     * Checks a nonce.
     *
     * @param nonce the proof's {@code nonce}, or {@code null} without one
     * @return {@code null} to accept, or the fresh nonce to challenge the client with
     * @throws Exception when the policy fails
     */
    @Nullable String challenge(@Nullable String nonce) throws Exception;
  }

  /**
   * What a proof must be bound to.
   *
   * @param method the request method
   * @param url the request's URL as the deployment's trusted public URL, not the Host header
   * @param accessToken the presented access token, or {@code null} at a token endpoint
   * @param boundThumbprint the token's {@code cnf.jkt}, or {@code null} when not yet bound
   */
  public record Target(
      String method, String url, @Nullable Secret accessToken, @Nullable String boundThumbprint) {
    /**
     * Checks the method.
     *
     * @throws IllegalArgumentException when the method is empty
     */
    public Target {
      if (method.isEmpty()) {
        throw new IllegalArgumentException("a method is required");
      }
    }
  }

  private final Clock clock;
  private final DpopReplayStore replay;
  private final Duration maxAge;
  private final Duration maxFuture;
  private final @Nullable NoncePolicy nonce;

  private DpopVerifier(Builder b, DpopReplayStore replay) {
    this.clock = b.clock;
    this.replay = replay;
    this.maxAge = b.maxAge;
    this.maxFuture = b.maxFuture;
    this.nonce = b.nonce;
  }

  /**
   * A builder.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Verifies a proof and spends it.
   *
   * @param proof the {@code DPoP} header's value
   * @param target what it must be bound to
   * @return the proof's key
   * @throws OAuth2Exception {@code invalid_dpop_proof}, or {@code use_dpop_nonce} with a {@code
   *     DPoP-Nonce} header
   * @throws IllegalArgumentException when the target URL is not a valid proof target
   * @throws Exception when the nonce policy or replay store fails
   */
  public DpopProof verify(String proof, Target target) throws Exception {
    String expectedHtu = DpopKey.htu(target.url());
    if (proof.length() > MAX_PROOF_LENGTH || proof.chars().filter(c -> c == '.').count() != 2) {
      throw invalid();
    }
    Map<String, @Nullable Object> header;
    try {
      header = Json.parseObject(Base64Url.decodeStrict(proof.substring(0, proof.indexOf('.'))));
    } catch (IllegalArgumentException e) {
      throw invalid();
    }
    if (!"dpop+jwt".equals(header.get("typ"))
        || !"ES256".equals(header.get("alg"))
        || header.containsKey("crit")
        || header.containsKey("b64")
        || !(header.get("jwk") instanceof Map<?, ?> rawJwk)) {
      throw invalid();
    }
    Map<String, @Nullable Object> jwk = new LinkedHashMap<>();
    for (Map.Entry<?, ?> e : rawJwk.entrySet()) {
      jwk.put(String.valueOf(e.getKey()), e.getValue());
    }
    if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
      throw invalid();
    }
    for (String member : PRIVATE_MEMBERS) {
      if (jwk.containsKey(member)) {
        throw invalid();
      }
    }
    Jwk.JwsKey key;
    String thumbprint;
    try {
      key = Jwk.importPublic(jwk);
      thumbprint = Jwk.thumbprint(jwk);
    } catch (IllegalArgumentException e) {
      throw invalid();
    }
    if (!key.alg().equals("ES256")) {
      throw invalid();
    }
    Instant now = clock.instant();
    Optional<Jws.Verified> verified = Jws.verify(proof, key, now, Duration.ZERO);
    if (verified.isEmpty()) {
      throw invalid();
    }
    Map<String, @Nullable Object> claims = verified.get().payload();
    String htu;
    try {
      htu = claims.get("htu") instanceof String value ? DpopKey.htu(value) : "";
    } catch (IllegalArgumentException e) {
      throw invalid();
    }
    if (!htu.equals(expectedHtu) || !target.method().equals(claims.get("htm"))) {
      throw invalid();
    }
    Instant issued = Claims.numericDate(claims.get("iat"));
    if (!(claims.get("jti") instanceof String jti)
        || jti.isEmpty()
        || jti.length() > MAX_JTI_LENGTH
        || issued == null
        || issued.isBefore(now.minus(maxAge))
        || issued.isAfter(now.plus(maxFuture))) {
      throw invalid();
    }
    Secret accessToken = target.accessToken();
    if (accessToken != null
        && !(claims.get("ath") instanceof String ath
            && MessageDigest.isEqual(
                ath.getBytes(StandardCharsets.UTF_8),
                DpopKey.accessTokenHash(accessToken).getBytes(StandardCharsets.UTF_8)))) {
      throw invalid();
    }
    NoncePolicy policy = nonce;
    if (policy != null) {
      String fresh = policy.challenge(claims.get("nonce") instanceof String n ? n : null);
      if (fresh != null) {
        if (fresh.isEmpty() || fresh.indexOf('\r') >= 0 || fresh.indexOf('\n') >= 0) {
          throw new IllegalStateException("the nonce policy returned an invalid challenge");
        }
        throw OAuth2Exception.builder(ErrorCode.Standard.USE_DPOP_NONCE)
            .header("DPoP-Nonce", fresh)
            .build();
      }
    }
    String bound = target.boundThumbprint();
    if (bound != null && !bound.equals(thumbprint)) {
      throw invalid();
    }
    if (!replay.spend(thumbprint + ":" + jti, issued.plus(maxAge).plus(REPLAY_MARGIN))) {
      throw invalid();
    }
    Map<String, Object> publicJwk = new LinkedHashMap<>();
    for (String member : List.of("kty", "crv", "x", "y")) {
      Object value = jwk.get(member);
      if (value != null) {
        publicJwk.put(member, value);
      }
    }
    return new DpopProof(thumbprint, publicJwk);
  }

  private static OAuth2Exception invalid() {
    return OAuth2Exception.builder(ErrorCode.Standard.INVALID_DPOP_PROOF).build();
  }

  @Override
  public String toString() {
    return "DpopVerifier";
  }

  /** Builds a {@link DpopVerifier}. */
  public static final class Builder {
    private Clock clock = Clock.systemUTC();
    private @Nullable DpopReplayStore replay;
    private Duration maxAge = DEFAULT_MAX_AGE;
    private Duration maxFuture = DEFAULT_MAX_FUTURE;
    private @Nullable NoncePolicy nonce;

    private Builder() {}

    /**
     * The clock for the proof window.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * Where spent proofs are remembered. Required.
     *
     * @param store the store
     * @return this builder
     */
    public Builder replayStore(DpopReplayStore store) {
      this.replay = store;
      return this;
    }

    /**
     * The oldest accepted proof; {@link #DEFAULT_MAX_AGE} by default.
     *
     * @param maxAge the age, not negative
     * @return this builder
     */
    public Builder maxAge(Duration maxAge) {
      this.maxAge = maxAge;
      return this;
    }

    /**
     * The furthest accepted clock lead; {@link #DEFAULT_MAX_FUTURE} by default.
     *
     * @param maxFuture the lead, not negative
     * @return this builder
     */
    public Builder maxFuture(Duration maxFuture) {
      this.maxFuture = maxFuture;
      return this;
    }

    /**
     * Requires server-provided nonces (RFC 9449 section 8).
     *
     * @param policy the policy
     * @return this builder
     */
    public Builder noncePolicy(NoncePolicy policy) {
      this.nonce = policy;
      return this;
    }

    /**
     * Builds the verifier.
     *
     * @return the verifier
     * @throws IllegalArgumentException when no replay store is set or the window is negative
     */
    public DpopVerifier build() {
      DpopReplayStore store = replay;
      if (store == null) {
        throw new IllegalArgumentException("a replay store is required");
      }
      if (maxAge.isNegative() || maxFuture.isNegative()) {
        throw new IllegalArgumentException("the proof window cannot be negative");
      }
      return new DpopVerifier(this, store);
    }
  }
}

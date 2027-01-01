package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.stringMember;

import com.udibo.oauth2.DiscoveryCache;
import com.udibo.oauth2.MemoryDiscoveryCache;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Microsoft work, school and personal sign-in. Subjects combine the lowercase directory and object
 * IDs. Email stays unverified even when the ID token carries {@code xms_edov}.
 */
public final class MicrosoftProvider implements ExternalProvider {
  private static final String ID = "microsoft";
  private static final String HOST = "https://login.microsoftonline.com/";
  private static final String TEMPLATE = HOST + "{tenantid}/v2.0";
  private static final String PERSONAL = "9188040d-6c67-4c5b-b112-36a304b66dad";
  private static final Pattern GUID =
      Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
  private final String audience;
  private final String authority;
  private final String clientId;
  private final Secret secret;
  private final List<String> scopes;
  private final DiscoveryCache cache;
  private final Clock clock;
  private final Duration tolerance;
  private final HttpTransport transport;
  private final ProviderKeySet keys;

  private MicrosoftProvider(Builder builder) throws ExternalAuthException {
    if (!"common".equals(builder.audience)
        && !"organizations".equals(builder.audience)
        && !GUID.matcher(builder.audience).matches()) {
      throw failure(
          ExternalAuthErrorCode.CONFIGURATION,
          "Use common, organizations or a directory GUID as audience.");
    }
    audience = builder.audience.toLowerCase(Locale.ROOT);
    authority = issuer(audience);
    clientId = builder.clientId;
    secret = builder.secret;
    scopes = builder.scopes;
    clock = builder.clock;
    tolerance = builder.clockTolerance;
    cache =
        builder.discoveryCache == null
            ? MemoryDiscoveryCache.builder().clock(clock).build()
            : builder.discoveryCache;
    transport = builder.transport == null ? SocketHttpTransport.create() : builder.transport;
    keys =
        new ProviderKeySet(
            ID, displayName(), ProviderKeySet.DEFAULT_ALGORITHMS, true, transport, clock);
  }

  /**
   * Configure Microsoft sign-in.
   *
   * @param audience common, organizations or one directory GUID
   * @param clientId the application ID
   * @param clientSecret the application secret
   * @return a new builder
   */
  public static Builder builder(String audience, String clientId, Secret clientSecret) {
    return new Builder(audience, clientId, clientSecret);
  }

  @Override
  public String id() {
    return ID;
  }

  @Override
  public String displayName() {
    return "Microsoft";
  }

  @Override
  public List<String> defaultScopes() {
    return scopes;
  }

  @Override
  public boolean usesNonce() {
    return true;
  }

  @Override
  public boolean usesPkce() {
    return true;
  }

  private static String issuer(String tid) {
    return HOST + tid + "/v2.0";
  }

  private static ExternalAuthException failure(ExternalAuthErrorCode code, String message) {
    return new ExternalAuthException(ID, code, message);
  }

  private boolean allows(String tid) {
    return switch (audience) {
      case "common" -> true;
      case "organizations" -> !PERSONAL.equalsIgnoreCase(tid);
      default -> audience.equalsIgnoreCase(tid);
    };
  }

  private record Document(String authorization, String token, String jwks, boolean requireIssuer) {}

  private static String endpoint(Map<String, @Nullable Object> doc, String field)
      throws ExternalAuthException {
    String url = stringMember(doc, field);
    if (url == null || !ExternalShared.isProviderUrl(url))
      throw failure(
          ExternalAuthErrorCode.CONFIGURATION, "Invalid Microsoft discovery " + field + ".");
    return url;
  }

  private Document validate(byte[] data) throws ExternalAuthException {
    Map<String, @Nullable Object> doc = Json.parseObject(data);
    String expected = GUID.matcher(audience).matches() ? authority : TEMPLATE;
    if (!expected.equals(doc.get("issuer")))
      throw failure(ExternalAuthErrorCode.CONFIGURATION, "Unexpected Microsoft discovery issuer.");
    return new Document(
        endpoint(doc, "authorization_endpoint"),
        endpoint(doc, "token_endpoint"),
        endpoint(doc, "jwks_uri"),
        Boolean.TRUE.equals(doc.get("authorization_response_iss_parameter_supported")));
  }

  private String download() throws Exception {
    HttpResponse response =
        ExternalShared.get(
            transport,
            authority + "/.well-known/openid-configuration",
            Map.of("accept", "application/json"));
    if (!ExternalShared.isSuccess(response.status()))
      throw failure(ExternalAuthErrorCode.CONFIGURATION, "Microsoft discovery was unsuccessful.");
    byte[] data = response.body();
    validate(data);
    return new String(data, StandardCharsets.UTF_8);
  }

  private Document discover() throws ExternalAuthException, InterruptedException {
    try {
      // No ordinary issuer can contain a fragment.
      String document = cache.resolve(authority + "#microsoft", this::download).metadata();
      return validate(document.getBytes(StandardCharsets.UTF_8));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw new ExternalAuthException(
          ID,
          ExternalAuthErrorCode.CONFIGURATION,
          "Could not read the Microsoft discovery document.",
          e);
    }
  }

  @Override
  public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input)
      throws ExternalAuthException, InterruptedException {
    return OidcProvider.authorizationUrl(ID, clientId, discover().authorization(), input);
  }

  private boolean allowedIssuer(String value) {
    if (!value.startsWith(HOST)
        || !value.endsWith("/v2.0")
        || value.length() != HOST.length() + 36 + 5) return false;
    String tid = value.substring(HOST.length(), value.length() - 5);
    return GUID.matcher(tid).matches() && allows(tid);
  }

  private static String guid(Map<String, @Nullable Object> claims, String name)
      throws ExternalAuthException {
    String value = stringMember(claims, name);
    if (value == null || !GUID.matcher(value).matches())
      throw failure(
          ExternalAuthErrorCode.PROVIDER_ERROR, "Expected a GUID in the " + name + " claim.");
    return value;
  }

  private static @Nullable String text(Map<String, @Nullable Object> claims, String name) {
    String value = stringMember(claims, name);
    return value == null || value.isEmpty() ? null : value;
  }

  @Override
  public ExternalProfile fetchProfile(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    Document doc = discover();
    String callback = input.iss();
    if (callback == null ? doc.requireIssuer() : !allowedIssuer(callback))
      throw failure(
          ExternalAuthErrorCode.INVALID_CALLBACK,
          "Missing or disallowed Microsoft callback issuer.");
    List<Map.Entry<String, String>> form = new ArrayList<>();
    form.add(Map.entry("grant_type", "authorization_code"));
    form.add(Map.entry("code", input.code().expose()));
    form.add(Map.entry("redirect_uri", input.redirectUri()));
    form.add(Map.entry("client_id", clientId));
    form.add(Map.entry("client_secret", secret.expose()));
    Secret verifier = input.codeVerifier();
    if (verifier != null) form.add(Map.entry("code_verifier", verifier.expose()));
    TokenExchange.Result token =
        TokenExchange.run(
            transport,
            ID,
            displayName(),
            doc.token(),
            null,
            form,
            "id_token",
            "Check the Microsoft client credentials and redirect URI.",
            code ->
                "invalid_grant".equals(code)
                    ? "Microsoft rejected the code."
                    : "Check the client credentials and openid scope.");
    ProviderKeySet.Verified signed = keys.verifyWithKey(doc.jwks(), token.value());
    Map<String, @Nullable Object> claims = signed.claims();
    String tid = guid(claims, "tid");
    String expected = issuer(tid);
    IdTokenClaimCheck.check(
        ID,
        claims,
        expected,
        clientId,
        input.nonce(),
        AzpPolicy.CONDITIONAL,
        tolerance,
        clock.instant());
    Object published = signed.key().get("issuer");
    if (!TEMPLATE.equals(published) && !expected.equals(published))
      throw failure(
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "The signing key is not published for this issuer.");
    if (!allows(tid))
      throw failure(
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "The configured audience does not allow this directory.");
    if (callback != null && !expected.equals(callback))
      throw failure(
          ExternalAuthErrorCode.INVALID_CALLBACK, "The callback and token issuers differ.");
    if (claims.containsKey("at_hash")) {
      String access = text(token.raw(), "access_token");
      if (access == null
          || !(claims.get("at_hash") instanceof String hash)
          || !Crypto.timingSafeEqual(hash, OidcProvider.accessTokenHash(access)))
        throw failure(
            ExternalAuthErrorCode.PROVIDER_ERROR, "The access token hash does not match.");
    }
    String subject = (tid + ":" + guid(claims, "oid")).toLowerCase(Locale.ROOT);
    return new ExternalProfile(
        ID,
        subject,
        text(claims, "email"),
        false,
        text(claims, "name"),
        text(claims, "given_name"),
        text(claims, "family_name"),
        null,
        claims);
  }

  /** Optional Microsoft connector settings. */
  public static final class Builder {
    private final String audience;
    private final String clientId;
    private final Secret secret;
    private List<String> scopes = List.of("openid", "email", "profile");
    private @Nullable DiscoveryCache discoveryCache;
    private Clock clock = Clock.systemUTC();
    private Duration clockTolerance = OidcProvider.DEFAULT_CLOCK_TOLERANCE;
    private @Nullable HttpTransport transport;

    private Builder(String audience, String clientId, Secret secret) {
      this.audience = Objects.requireNonNull(audience);
      this.clientId = Objects.requireNonNull(clientId);
      this.secret = Objects.requireNonNull(secret);
    }

    /**
     * The scopes requested when the caller names none. Defaults to {@code openid email profile}.
     *
     * @param scopes the scopes
     * @return this builder
     */
    public Builder scopes(List<String> scopes) {
      this.scopes = List.copyOf(scopes);
      return this;
    }

    /**
     * A discovery cache shared by connectors built per request.
     *
     * @param cache the cache
     * @return this builder
     */
    public Builder discoveryCache(DiscoveryCache cache) {
      this.discoveryCache = Objects.requireNonNull(cache, "cache");
      return this;
    }

    /**
     * The time source for ID token expiry and the JWKS cache. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * The clock tolerance for the ID token's {@code exp}, {@code nbf} and {@code iat}. Defaults to
     * {@link OidcProvider#DEFAULT_CLOCK_TOLERANCE}.
     *
     * @param tolerance a non-negative duration
     * @return this builder
     * @throws IllegalArgumentException when {@code tolerance} is negative
     */
    public Builder clockTolerance(Duration tolerance) {
      if (tolerance.isNegative()) {
        throw new IllegalArgumentException("the clock tolerance must not be negative");
      }
      this.clockTolerance = tolerance;
      return this;
    }

    /**
     * The transport for all provider traffic. Defaults to {@link SocketHttpTransport#create()},
     * which refuses private networks. Each URL must be {@code https} ({@code http} only on
     * localhost), and a redirect is refused.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = Objects.requireNonNull(transport, "transport");
      return this;
    }

    /**
     * Build the connector.
     *
     * @return the configured connector
     * @throws ExternalAuthException for an invalid audience
     */
    public MicrosoftProvider build() throws ExternalAuthException {
      return new MicrosoftProvider(this);
    }
  }
}

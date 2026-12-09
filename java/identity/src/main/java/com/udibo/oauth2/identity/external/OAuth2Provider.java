package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.assertAuthorizationResponseIssuer;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
import static com.udibo.oauth2.identity.external.ExternalShared.errorBodySuffix;
import static com.udibo.oauth2.identity.external.ExternalShared.get;
import static com.udibo.oauth2.identity.external.ExternalShared.isSuccess;
import static com.udibo.oauth2.identity.external.ExternalShared.readFailed;
import static com.udibo.oauth2.identity.external.ExternalShared.stringMember;
import static com.udibo.oauth2.identity.external.ExternalShared.withQueryParams;

import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A plain OAuth 2.0 connector (no discovery, no ID token) whose profile comes from a user-info
 * endpoint or the token response, mapped by the application. The client authenticates with {@code
 * client_secret} in the form.
 *
 * <pre>{@code
 * ExternalProvider gitlab =
 *     OAuth2Provider.builder("gitlab", "GitLab")
 *         .authorizationEndpoint("https://gitlab.com/oauth/authorize")
 *         .tokenEndpoint("https://gitlab.com/oauth/token")
 *         .userInfoEndpoint("https://gitlab.com/api/v4/user")
 *         .client(clientId, clientSecret)
 *         .scopes(List.of("read_user"))
 *         .mapProfile((profile, tokens) -> OAuth2ProfileMapping.of(String.valueOf(profile.get("id"))))
 *         .build();
 * }</pre>
 */
public final class OAuth2Provider implements ExternalProvider {
  private static final String DISCORD_AUTHORIZE_URL = "https://discord.com/oauth2/authorize";
  private static final String DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token";
  private static final String DISCORD_USER_URL = "https://discord.com/api/users/@me";

  private final String id;
  private final String displayName;
  private final String authorizationEndpoint;
  private final String tokenEndpoint;
  private final @Nullable String userInfoEndpoint;
  private final String clientId;
  private final Secret clientSecret;
  private final OAuth2ProfileMapper mapProfile;
  private final List<String> defaultScopes;
  private final String scopeSeparator;
  private final boolean usesPkce;
  private final List<Map.Entry<String, String>> authorizationParams;
  private final @Nullable String issuer;
  private final boolean issParameterSupported;
  private final HttpTransport transport;

  private OAuth2Provider(Builder builder) {
    this.id = builder.id;
    this.displayName = builder.displayName;
    this.authorizationEndpoint = required(builder.authorizationEndpoint, "authorizationEndpoint");
    this.tokenEndpoint = required(builder.tokenEndpoint, "tokenEndpoint");
    this.userInfoEndpoint = builder.userInfoEndpoint;
    this.clientId = required(builder.clientId, "client");
    this.clientSecret = required(builder.clientSecret, "client");
    this.mapProfile = required(builder.mapProfile, "mapProfile");
    this.defaultScopes = List.copyOf(builder.scopes);
    this.scopeSeparator = builder.scopeSeparator;
    this.usesPkce = builder.usesPkce;
    List<Map.Entry<String, String>> params = new ArrayList<>();
    builder.authorizationParams.forEach((name, value) -> params.add(Map.entry(name, value)));
    this.authorizationParams = List.copyOf(params);
    this.issuer = builder.issuer;
    this.issParameterSupported = builder.issParameterSupported;
    HttpTransport chosen = builder.transport;
    this.transport = chosen == null ? SocketHttpTransport.create() : chosen;
  }

  private static <T> T required(@Nullable T value, String name) {
    if (value == null) {
      throw new IllegalStateException("OAuth2Provider needs " + name + "(...) before build()");
    }
    return value;
  }

  /**
   * Starts a connector named {@code id} (used in profiles and errors) and {@code displayName} (used
   * in messages). The endpoints, client, and profile mapper are required; it requests no scopes
   * until {@link Builder#scopes} and runs without PKCE until {@link Builder#usesPkce}.
   *
   * @param id the connector id
   * @param displayName the connector name
   * @return the builder
   */
  public static Builder builder(String id, String displayName) {
    return new Builder(id, displayName);
  }

  /**
   * The Discord connector: id {@code discord}, scopes {@code identify email}, and the profile from
   * {@code /users/@me} ({@code verified} is the email flag; the name is {@code global_name}, else
   * {@code username}). Change the scopes or the transport on the builder, then build it.
   *
   * @param clientId the Discord application's client id
   * @param clientSecret the Discord application's client secret
   * @return the builder
   */
  public static Builder discord(String clientId, Secret clientSecret) {
    return builder("discord", "Discord")
        .authorizationEndpoint(DISCORD_AUTHORIZE_URL)
        .tokenEndpoint(DISCORD_TOKEN_URL)
        .userInfoEndpoint(DISCORD_USER_URL)
        .client(clientId, clientSecret)
        .scopes(List.of("identify", "email"))
        .mapProfile(OAuth2Provider::discordProfile);
  }

  private static OAuth2ProfileMapping discordProfile(
      Map<String, @Nullable Object> profile, OAuth2TokenResult tokens) {
    String subject = stringMember(profile, "id");
    String name = stringMember(profile, "global_name");
    if (name == null || name.isEmpty()) {
      name = stringMember(profile, "username");
    }
    return OAuth2ProfileMapping.of(subject == null ? "" : subject)
        .withEmail(stringMember(profile, "email"), Boolean.TRUE.equals(profile.get("verified")))
        .withNames(name, null, null)
        .withPicture(discordAvatar(profile));
  }

  private static @Nullable String discordAvatar(Map<String, @Nullable Object> user) {
    String id = stringMember(user, "id");
    String avatar = stringMember(user, "avatar");
    if (id == null || avatar == null || avatar.isEmpty()) {
      return null;
    }
    String extension = avatar.startsWith("a_") ? "gif" : "png";
    return "https://cdn.discordapp.com/avatars/" + id + "/" + avatar + "." + extension;
  }

  @Override
  public String id() {
    return id;
  }

  @Override
  public String displayName() {
    return displayName;
  }

  @Override
  public List<String> defaultScopes() {
    return defaultScopes;
  }

  @Override
  public boolean usesPkce() {
    return usesPkce;
  }

  @Override
  public boolean usesNonce() {
    return false;
  }

  @Override
  public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input)
      throws ExternalAuthException {
    List<Map.Entry<String, String>> params = new ArrayList<>(authorizationParams);
    params.add(Map.entry("response_type", "code"));
    params.add(Map.entry("client_id", clientId));
    params.add(Map.entry("redirect_uri", input.redirectUri()));
    params.add(Map.entry("scope", String.join(scopeSeparator, input.scopes())));
    params.add(Map.entry("state", input.state()));
    Secret verifier = input.codeVerifier();
    if (verifier != null && !verifier.expose().isEmpty()) {
      params.add(Map.entry("code_challenge", Pkce.codeChallenge(verifier)));
      params.add(Map.entry("code_challenge_method", Pkce.S256));
    }
    String prompt = input.prompt();
    if (prompt != null && !prompt.isEmpty()) {
      params.add(Map.entry("prompt", prompt));
    }
    try {
      return withQueryParams(authorizationEndpoint, params);
    } catch (IllegalArgumentException e) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "authorization endpoint \""
              + authorizationEndpoint
              + "\" is not a valid URL ("
              + describe(e)
              + ").",
          e);
    }
  }

  @Override
  public ExternalProfile fetchProfile(ExternalProfileInput input) throws Exception {
    if (issuer != null) {
      assertAuthorizationResponseIssuer(id, input.iss(), issuer, issParameterSupported);
    }
    OAuth2TokenResult tokens = exchangeCode(input);
    Map<String, @Nullable Object> profile =
        userInfoEndpoint == null ? tokens.raw() : fetchUserInfo(userInfoEndpoint, tokens);
    OAuth2ProfileMapping mapped = mapProfile.map(profile, tokens);
    if (mapped.subject().isEmpty()) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "the " + displayName + " profile is missing a stable subject id.");
    }
    return new ExternalProfile(
        id,
        mapped.subject(),
        mapped.email(),
        mapped.emailVerified(),
        mapped.name(),
        mapped.givenName(),
        mapped.familyName(),
        mapped.picture(),
        profile);
  }

  private OAuth2TokenResult exchangeCode(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    List<Map.Entry<String, String>> form = new ArrayList<>();
    form.add(Map.entry("grant_type", "authorization_code"));
    form.add(Map.entry("code", input.code().expose()));
    form.add(Map.entry("redirect_uri", input.redirectUri()));
    form.add(Map.entry("client_id", clientId));
    form.add(Map.entry("client_secret", clientSecret.expose()));
    Secret verifier = input.codeVerifier();
    if (verifier != null && !verifier.expose().isEmpty()) {
      form.add(Map.entry("code_verifier", verifier.expose()));
    }
    TokenExchange.Result result =
        TokenExchange.run(
            transport,
            id,
            displayName,
            tokenEndpoint,
            form,
            "access_token",
            "Check that clientId/clientSecret and the redirect URI match the "
                + displayName
                + " app registration, then try again.",
            OAuth2Provider::tokenErrorHint);
    return new OAuth2TokenResult(Secret.of(result.value()), result.raw());
  }

  private Map<String, @Nullable Object> fetchUserInfo(String url, OAuth2TokenResult tokens)
      throws ExternalAuthException, InterruptedException {
    String source = "the " + displayName + " profile endpoint";
    HttpResponse response;
    try {
      response =
          get(
              transport,
              url,
              Map.of(
                  "authorization",
                  "Bearer " + tokens.accessToken().expose(),
                  "accept",
                  "application/json"));
    } catch (Exception e) {
      throw readFailed(id, source, e);
    }
    if (!isSuccess(response.status())) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "profile endpoint responded with HTTP "
              + response.status()
              + errorBodySuffix(response.body())
              + ". The access token was issued but lacks profile access — ensure the identity"
              + " scope is requested.");
    }
    Object parsed;
    try {
      parsed = Json.parse(response.body());
    } catch (Json.JsonException e) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          source + " returned a response that was not valid JSON (" + describe(e) + ").",
          e);
    }
    if (!(parsed instanceof Map<?, ?>)) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          source + " returned JSON that was not an object.");
    }
    @SuppressWarnings("unchecked")
    Map<String, @Nullable Object> profile = (Map<String, @Nullable Object>) parsed;
    return profile;
  }

  private static String tokenErrorHint(@Nullable String error) {
    if ("invalid_client".equals(error) || "unauthorized_client".equals(error)) {
      return "The provider rejected the client credentials — check clientId and clientSecret"
          + " against the app registration.";
    }
    if ("invalid_grant".equals(error)) {
      return "The provider rejected the code — it expired, was already used, or the redirect URI"
          + " does not match the registered one. Ask the user to start again.";
    }
    if ("invalid_scope".equals(error)) {
      return "The provider rejected the requested scopes — check the connector's scopes against"
          + " what the app registration allows.";
    }
    return "The code may have expired or already been used — ask the user to start again.";
  }

  @Override
  public String toString() {
    return "OAuth2Provider[id=" + id + ", clientId=" + clientId + "]";
  }

  /** Builds an {@link OAuth2Provider}. */
  public static final class Builder {
    private final String id;
    private final String displayName;
    private @Nullable String authorizationEndpoint;
    private @Nullable String tokenEndpoint;
    private @Nullable String userInfoEndpoint;
    private @Nullable String clientId;
    private @Nullable Secret clientSecret;
    private @Nullable OAuth2ProfileMapper mapProfile;
    private List<String> scopes = List.of();
    private String scopeSeparator = " ";
    private boolean usesPkce;
    private final Map<String, String> authorizationParams = new LinkedHashMap<>();
    private @Nullable String issuer;
    private boolean issParameterSupported;
    private @Nullable HttpTransport transport;

    private Builder(String id, String displayName) {
      this.id = Objects.requireNonNull(id, "id");
      this.displayName = Objects.requireNonNull(displayName, "displayName");
    }

    /**
     * The authorization endpoint. Required.
     *
     * @param url the endpoint
     * @return this builder
     */
    public Builder authorizationEndpoint(String url) {
      this.authorizationEndpoint = Objects.requireNonNull(url, "url");
      return this;
    }

    /**
     * The token endpoint. Required.
     *
     * @param url the endpoint
     * @return this builder
     */
    public Builder tokenEndpoint(String url) {
      this.tokenEndpoint = Objects.requireNonNull(url, "url");
      return this;
    }

    /**
     * The user-info (profile) endpoint, read with the access token. Without one, the profile is the
     * token response.
     *
     * @param url the endpoint
     * @return this builder
     */
    public Builder userInfoEndpoint(String url) {
      this.userInfoEndpoint = Objects.requireNonNull(url, "url");
      return this;
    }

    /**
     * The client credentials, sent in the token request form. Required.
     *
     * @param clientId the client id
     * @param clientSecret the client secret
     * @return this builder
     */
    public Builder client(String clientId, Secret clientSecret) {
      this.clientId = Objects.requireNonNull(clientId, "clientId");
      this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
      return this;
    }

    /**
     * Maps the profile to the normalized fields. Required.
     *
     * @param mapProfile the mapper
     * @return this builder
     */
    public Builder mapProfile(OAuth2ProfileMapper mapProfile) {
      this.mapProfile = Objects.requireNonNull(mapProfile, "mapProfile");
      return this;
    }

    /**
     * The scopes requested when the caller names none. Defaults to none.
     *
     * @param scopes the scopes
     * @return this builder
     */
    public Builder scopes(List<String> scopes) {
      this.scopes = List.copyOf(scopes);
      return this;
    }

    /**
     * Joins scopes with {@code separator} instead of a space (some providers want a comma).
     *
     * @param separator the separator
     * @return this builder
     */
    public Builder scopeSeparator(String separator) {
      this.scopeSeparator = Objects.requireNonNull(separator, "separator");
      return this;
    }

    /**
     * Sends a PKCE S256 challenge and the verifier. Defaults to {@code false}.
     *
     * @param usesPkce whether to run PKCE
     * @return this builder
     */
    public Builder usesPkce(boolean usesPkce) {
      this.usesPkce = usesPkce;
      return this;
    }

    /**
     * Adds a fixed parameter to every authorization URL (an {@code audience}, a tenant hint). The
     * protocol's own parameters are written after these, so a same-named one here cannot replace
     * {@code state} or downgrade PKCE.
     *
     * @param name the parameter name
     * @param value the value
     * @return this builder
     */
    public Builder authorizationParam(String name, String value) {
      authorizationParams.put(
          Objects.requireNonNull(name, "name"), Objects.requireNonNull(value, "value"));
      return this;
    }

    /**
     * The provider's issuer identifier, for the RFC 9207 check: a callback {@code iss} that is not
     * exactly this value is refused before the code is redeemed. Unset, the callback's {@code iss}
     * is not checked.
     *
     * @param issuer the issuer identifier
     * @param issParameterSupported {@code true} when the provider always sends {@code iss} (its
     *     metadata advertises {@code authorization_response_iss_parameter_supported}), so a
     *     callback without one is refused
     * @return this builder
     */
    public Builder issuer(String issuer, boolean issParameterSupported) {
      this.issuer = Objects.requireNonNull(issuer, "issuer");
      this.issParameterSupported = issParameterSupported;
      return this;
    }

    /**
     * The transport for all provider traffic. Defaults to {@link SocketHttpTransport#create()}.
     * Each request carries a 10 second deadline and a 64 KiB response limit; a redirect from the
     * token endpoint is refused.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = Objects.requireNonNull(transport, "transport");
      return this;
    }

    /**
     * Builds the connector.
     *
     * @return the connector
     * @throws IllegalStateException when the endpoints, client, or mapper are missing
     */
    public OAuth2Provider build() {
      return new OAuth2Provider(this);
    }
  }
}

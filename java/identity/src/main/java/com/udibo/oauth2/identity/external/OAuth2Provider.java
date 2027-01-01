package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.MAX_PROVIDER_RESPONSE_BYTES;
import static com.udibo.oauth2.identity.external.ExternalShared.assertAuthorizationResponseIssuer;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
import static com.udibo.oauth2.identity.external.ExternalShared.errorBodySuffix;
import static com.udibo.oauth2.identity.external.ExternalShared.get;
import static com.udibo.oauth2.identity.external.ExternalShared.isSuccess;
import static com.udibo.oauth2.identity.external.ExternalShared.readFailed;
import static com.udibo.oauth2.identity.external.ExternalShared.stringMember;
import static com.udibo.oauth2.identity.external.ExternalShared.withQueryParams;

import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.ClientAuthMethod;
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
 * client_secret} in the form, or as {@link Builder#tokenEndpointAuthMethod} says.
 *
 * {@snippet class="com.udibo.oauth2.identity.snippets.IdentitySnippets" region="oauth2-provider"}
 */
public final class OAuth2Provider implements ExternalProvider {
  private static final String DISCORD_AUTHORIZE_URL = "https://discord.com/api/oauth2/authorize";
  private static final String DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token";
  private static final String DISCORD_USER_URL = "https://discord.com/api/users/@me";

  private final String id;
  private final String displayName;
  private final String authorizationEndpoint;
  private final String tokenEndpoint;
  private final @Nullable String userInfoEndpoint;
  private final String clientId;
  private final Secret clientSecret;
  private final ClientAuthMethod authMethod;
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
    this.authMethod = builder.authMethod;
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

  /** Authorization parameters the connector owns: credentials and bindings. */
  private static final List<String> RESERVED_AUTHORIZATION_PARAMS =
      List.of(
          "client_secret",
          "code_verifier",
          "access_token",
          "code_challenge",
          "code_challenge_method",
          "nonce");

  /** Refuses cleartext or credential-carrying endpoints and reserved authorization parameters. */
  private void check() throws ExternalAuthException {
    checkUrl("authorizationEndpoint", authorizationEndpoint);
    checkUrl("tokenEndpoint", tokenEndpoint);
    checkUrl("userInfoEndpoint", userInfoEndpoint);
    checkUrl("issuer", issuer);
    if (authMethod == ClientAuthMethod.NONE) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "tokenEndpointAuthMethod must be CLIENT_SECRET_BASIC or CLIENT_SECRET_POST.");
    }
    java.util.Set<String> named = new java.util.HashSet<>();
    String query = java.net.URI.create(authorizationEndpoint).getRawQuery();
    if (query != null) {
      for (Map.Entry<String, String> pair : ExternalShared.formDecode(query)) {
        named.add(pair.getKey());
      }
    }
    for (Map.Entry<String, String> param : authorizationParams) {
      named.add(param.getKey());
    }
    for (String name : RESERVED_AUTHORIZATION_PARAMS) {
      if (named.contains(name)) {
        throw new ExternalAuthException(
            id,
            ExternalAuthErrorCode.CONFIGURATION,
            "authorization parameters must not set \""
                + name
                + "\": it is a credential or a binding the connector owns.");
      }
    }
  }

  private void checkUrl(String name, @Nullable String value) throws ExternalAuthException {
    if (value != null && !ExternalShared.isProviderUrl(value)) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          name
              + " must be an https URL without user information or a fragment, so the client"
              + " secret and tokens never travel in cleartext. Only localhost, 127.0.0.1 and"
              + " [::1] may use http, for development.");
    }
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
        .issuer("https://discord.com", true)
        .usesPkce(true)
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
    if (id == null
        || avatar == null
        || !id.matches("[0-9]+")
        || !avatar.matches("(a_)?[0-9a-f]{1,64}")) {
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
    ExternalShared.addPkceAndPrompt(params, input);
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
    } else if (input.iss() != null) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.INVALID_CALLBACK,
          "the callback carries an \"iss\" (RFC 9207) but no issuer is configured to check it"
              + " against — set the provider's issuer identifier with issuer(...).");
    }
    OAuth2TokenResult tokens = exchangeCode(input);
    Map<String, @Nullable Object> profile =
        userInfoEndpoint == null ? tokens.raw() : fetchUserInfo(userInfoEndpoint, tokens);
    OAuth2ProfileMapping mapped = mapProfile.map(profile, tokens);
    // The token response holds the access token: only a profile endpoint's answer is raw.
    Map<String, @Nullable Object> raw = profile;
    if (userInfoEndpoint == null) {
      raw = new LinkedHashMap<>();
    }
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
        raw);
  }

  private OAuth2TokenResult exchangeCode(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    List<Map.Entry<String, String>> form = new ArrayList<>();
    form.add(Map.entry("grant_type", "authorization_code"));
    form.add(Map.entry("code", input.code().expose()));
    form.add(Map.entry("redirect_uri", input.redirectUri()));
    String authorization = null;
    if (authMethod == ClientAuthMethod.CLIENT_SECRET_BASIC) {
      authorization = BasicAuth.encode(clientId, clientSecret);
    } else {
      form.add(Map.entry("client_id", clientId));
      form.add(Map.entry("client_secret", clientSecret.expose()));
    }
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
            authorization,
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
    SentCredentials sent = new SentCredentials().with(tokens.accessToken()).with(clientSecret);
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
      throw readFailed(id, source, e, MAX_PROVIDER_RESPONSE_BYTES, sent);
    }
    if (!isSuccess(response.status())) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "profile endpoint responded with HTTP "
              + response.status()
              + errorBodySuffix(response.body(), sent)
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
    private ClientAuthMethod authMethod = ClientAuthMethod.CLIENT_SECRET_POST;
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
     * The client credentials, sent as {@link #tokenEndpointAuthMethod} says. Required.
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
     * How the client secret reaches the token endpoint. Defaults to {@link
     * ClientAuthMethod#CLIENT_SECRET_POST}; choose {@link ClientAuthMethod#CLIENT_SECRET_BASIC} for
     * a provider that reads it only from an HTTP Basic header.
     *
     * @param method the method; {@link #build} refuses {@link ClientAuthMethod#NONE}
     * @return this builder
     */
    public Builder tokenEndpointAuthMethod(ClientAuthMethod method) {
      this.authMethod = Objects.requireNonNull(method, "method");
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
     * @throws ExternalAuthException {@code configuration} when an endpoint or the issuer is not
     *     {@code https} (plain {@code http} only on {@code localhost}, {@code 127.0.0.1} or {@code
     *     [::1]}) or carries user information or a fragment, when {@link #tokenEndpointAuthMethod}
     *     is {@link ClientAuthMethod#NONE}, or when the authorization endpoint's query or {@link
     *     #authorizationParam} sets a credential or binding the connector owns ({@code
     *     client_secret}, {@code code_verifier}, {@code access_token}, {@code code_challenge},
     *     {@code code_challenge_method}, {@code nonce})
     */
    public OAuth2Provider build() throws ExternalAuthException {
      OAuth2Provider provider = new OAuth2Provider(this);
      provider.check();
      return provider;
    }
  }
}

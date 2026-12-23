package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.assertAuthorizationResponseIssuer;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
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
 * The GitHub OAuth App connector (id {@code github}, scopes {@code read:user user:email}, always
 * with PKCE). The user comes from {@code /user}; the email is the primary address from {@code
 * /user/emails}, else a verified one, else the first, else the public profile email, and {@code
 * emailVerified} is that entry's {@code verified}.
 */
public final class GithubProvider implements ExternalProvider {
  private static final String PROVIDER = "github";
  private static final String GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
  private static final String GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
  private static final String GITHUB_USER_URL = "https://api.github.com/user";
  private static final String GITHUB_EMAILS_URL = "https://api.github.com/user/emails";
  private static final String GITHUB_ISSUER = "https://github.com";

  private final String clientId;
  private final Secret clientSecret;
  private final List<String> defaultScopes;
  private final HttpTransport transport;

  private GithubProvider(Builder builder) {
    this.clientId = builder.clientId;
    this.clientSecret = builder.clientSecret;
    this.defaultScopes = builder.scopes;
    HttpTransport chosen = builder.transport;
    this.transport = chosen == null ? SocketHttpTransport.create() : chosen;
  }

  /**
   * Starts a connector for the GitHub OAuth App with these credentials.
   *
   * @param clientId the OAuth App's client id
   * @param clientSecret the OAuth App's client secret
   * @return the builder
   */
  public static Builder builder(String clientId, Secret clientSecret) {
    return new Builder(clientId, clientSecret);
  }

  @Override
  public String id() {
    return PROVIDER;
  }

  @Override
  public String displayName() {
    return "GitHub";
  }

  @Override
  public List<String> defaultScopes() {
    return defaultScopes;
  }

  @Override
  public boolean usesPkce() {
    return true;
  }

  @Override
  public boolean usesNonce() {
    return false;
  }

  @Override
  public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input) {
    List<Map.Entry<String, String>> params = new ArrayList<>();
    params.add(Map.entry("client_id", clientId));
    params.add(Map.entry("redirect_uri", input.redirectUri()));
    params.add(Map.entry("scope", String.join(" ", input.scopes())));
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
    return withQueryParams(GITHUB_AUTHORIZE_URL, params);
  }

  @Override
  public ExternalProfile fetchProfile(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    assertAuthorizationResponseIssuer(PROVIDER, input.iss(), GITHUB_ISSUER, false);
    List<Map.Entry<String, String>> form = new ArrayList<>();
    form.add(Map.entry("client_id", clientId));
    form.add(Map.entry("client_secret", clientSecret.expose()));
    form.add(Map.entry("code", input.code().expose()));
    form.add(Map.entry("redirect_uri", input.redirectUri()));
    Secret verifier = input.codeVerifier();
    if (verifier != null && !verifier.expose().isEmpty()) {
      form.add(Map.entry("code_verifier", verifier.expose()));
    }
    TokenExchange.Result token =
        TokenExchange.run(
            transport,
            PROVIDER,
            "GitHub",
            GITHUB_TOKEN_URL,
            form,
            "access_token",
            "Check that clientId/clientSecret match the GitHub OAuth App and try again.",
            GithubProvider::tokenErrorHint);
    Secret accessToken = Secret.of(token.value());
    // Sequential: the library starts no threads.
    Object userValue = getJson(GITHUB_USER_URL, accessToken);
    if (!(userValue instanceof Map<?, ?> userMap) || userMap.get("id") == null) {
      throw new ExternalAuthException(
          PROVIDER,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "could not load the user profile from "
              + GITHUB_USER_URL
              + ". The access token was issued but lacks profile access — ensure the"
              + " \"read:user\" scope is requested.");
    }
    @SuppressWarnings("unchecked")
    Map<String, @Nullable Object> user = (Map<String, @Nullable Object>) userValue;
    String subject = githubUserId(user.get("id"));
    if (subject == null) {
      throw new ExternalAuthException(
          PROVIDER,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "the GitHub profile's id is not a positive integer.");
    }
    Object emails = getJson(GITHUB_EMAILS_URL, accessToken);
    EmailEntry chosen = chooseEmail(emails);
    String email = chosen == null ? stringMember(user, "email") : chosen.email();
    Map<String, @Nullable Object> raw = new LinkedHashMap<>(user);
    if (emails instanceof List<?>) {
      raw.put("emails", emails);
    }
    return new ExternalProfile(
        PROVIDER,
        subject,
        email,
        chosen != null && chosen.verified(),
        stringMember(user, "name"),
        null,
        null,
        stringMember(user, "avatar_url"),
        raw);
  }

  /** The largest GitHub user id, the largest unsigned 64-bit integer. */
  private static final java.math.BigInteger MAX_GITHUB_USER_ID =
      new java.math.BigInteger("18446744073709551615");

  /** The largest integer JavaScript holds exactly, {@code Number.MAX_SAFE_INTEGER}. */
  private static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

  /**
   * The id's decimal text when it is a positive integer no larger than {@link #MAX_GITHUB_USER_ID}
   * (a JSON number only up to {@link #MAX_SAFE_INTEGER}, as TypeScript reads it), else {@code
   * null}.
   */
  private static @Nullable String githubUserId(@Nullable Object value) {
    String text;
    if (value instanceof Long n && Math.abs(n) <= MAX_SAFE_INTEGER) {
      text = Long.toString(n);
    } else if (value instanceof String s) {
      text = s;
    } else {
      return null;
    }
    if (!text.matches("[1-9][0-9]{0,19}")
        || new java.math.BigInteger(text).compareTo(MAX_GITHUB_USER_ID) > 0) {
      return null;
    }
    return text;
  }

  private record EmailEntry(String email, boolean primary, boolean verified) {}

  private static @Nullable EmailEntry chooseEmail(@Nullable Object raw) {
    if (!(raw instanceof List<?> list)) {
      return null;
    }
    List<EmailEntry> entries = new ArrayList<>();
    for (Object item : list) {
      if (item instanceof Map<?, ?> entry
          && entry.get("email") instanceof String email
          && !email.isEmpty()) {
        entries.add(
            new EmailEntry(
                email,
                Boolean.TRUE.equals(entry.get("primary")),
                Boolean.TRUE.equals(entry.get("verified"))));
      }
    }
    for (EmailEntry entry : entries) {
      if (entry.primary()) {
        return entry;
      }
    }
    for (EmailEntry entry : entries) {
      if (entry.verified()) {
        return entry;
      }
    }
    return entries.isEmpty() ? null : entries.get(0);
  }

  /** The JSON body, or {@code null} when GitHub answers a non-2xx status. */
  private @Nullable Object getJson(String url, Secret accessToken)
      throws ExternalAuthException, InterruptedException {
    HttpResponse response;
    try {
      response =
          get(
              transport,
              url,
              Map.of(
                  "authorization",
                  "Bearer " + accessToken.expose(),
                  "accept",
                  "application/vnd.github+json"));
    } catch (Exception e) {
      throw readFailed(PROVIDER, url, e);
    }
    if (!isSuccess(response.status())) {
      return null;
    }
    try {
      return Json.parse(response.body());
    } catch (Json.JsonException e) {
      throw new ExternalAuthException(
          PROVIDER,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          url + " returned a response that was not valid JSON (" + describe(e) + ").",
          e);
    }
  }

  private static String tokenErrorHint(@Nullable String error) {
    if ("incorrect_client_credentials".equals(error)) {
      return "Check clientId/clientSecret against the GitHub OAuth App settings.";
    }
    if ("redirect_uri_mismatch".equals(error)) {
      return "The redirectUri must exactly match the \"Authorization callback URL\" configured on"
          + " the GitHub OAuth App.";
    }
    if ("bad_verification_code".equals(error)) {
      return "The code expired or was already used — ask the user to start signing in again.";
    }
    return "See https://docs.github.com/apps/oauth-apps for the error's meaning.";
  }

  @Override
  public String toString() {
    return "GithubProvider[clientId=" + clientId + "]";
  }

  /** Builds a {@link GithubProvider}. */
  public static final class Builder {
    private final String clientId;
    private final Secret clientSecret;
    private List<String> scopes = List.of("read:user", "user:email");
    private @Nullable HttpTransport transport;

    private Builder(String clientId, Secret clientSecret) {
      this.clientId = Objects.requireNonNull(clientId, "clientId");
      this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
    }

    /**
     * The scopes requested when the caller names none. Defaults to {@code read:user user:email}.
     *
     * @param scopes the scopes
     * @return this builder
     */
    public Builder scopes(List<String> scopes) {
      this.scopes = List.copyOf(scopes);
      return this;
    }

    /**
     * The transport for all GitHub traffic. Defaults to {@link SocketHttpTransport#create()}.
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
     */
    public GithubProvider build() {
      return new GithubProvider(this);
    }
  }
}

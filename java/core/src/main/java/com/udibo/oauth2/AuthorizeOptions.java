package com.udibo.oauth2;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * One authorization request for {@link DirectClient#authorize}: the registered redirect URI, the
 * scope, extra provider parameters, and the application values the callback hands back.
 *
 * <p>{@link #returnTo()} and {@link #replacesSession()} come from the application at sign-in; the
 * callback returns them from storage and never reads them from the inbound callback URL.
 *
 * @param redirectUri the exact registered redirect URI
 * @param scope the scope to request, or {@code null} to send none
 * @param params extra provider parameters; the parameters the client owns are refused
 * @param maxAge the {@code max_age} to request; absent sends none
 * @param returnTo the application URL to go to after the callback, or {@code null}
 * @param replacesSession the session the callback should end when it opens the new one, or {@code
 *     null}
 * @param scopeForwarded whether the browser chose the scope, or {@code null} when not recorded
 * @param origin the origin ({@code scheme://host[:port]}) to move the authorization endpoint to,
 *     keeping its path, or {@code null} to use it as configured or discovered; see {@link
 *     Builder#origin(String)}
 */
public record AuthorizeOptions(
    String redirectUri,
    @Nullable Scope scope,
    Map<String, String> params,
    Presence<Long> maxAge,
    @Nullable String returnTo,
    @Nullable Secret replacesSession,
    @Nullable Boolean scopeForwarded,
    @Nullable String origin) {
  /** The authorization parameters the client sets itself, compared case-insensitively. */
  public static final Set<String> RESERVED_PARAMS =
      Set.of(
          "response_type",
          "client_id",
          "redirect_uri",
          "state",
          "code_challenge_method",
          "code_challenge",
          "scope",
          "request",
          "request_uri",
          "dpop_jkt",
          "nonce",
          "response_mode",
          "max_age");

  /**
   * Checks the parameters: names are letters, digits, {@code _} and {@code -}, and none is one the
   * client sets.
   */
  public AuthorizeOptions {
    Objects.requireNonNull(redirectUri, "redirectUri");
    Objects.requireNonNull(maxAge, "maxAge");
    for (String name : params.keySet()) {
      if (name.isEmpty()
          || !name.chars()
              .allMatch(c -> c < 0x80 && (Character.isLetterOrDigit(c) || c == '_' || c == '-'))
          || RESERVED_PARAMS.contains(name.toLowerCase(Locale.ROOT))) {
        throw new IllegalArgumentException("invalid or reserved authorization parameter");
      }
    }
    params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
    if (maxAge instanceof Presence.Value<Long> value && value.value() < 0) {
      throw new IllegalArgumentException("maxAge must not be negative");
    }
  }

  /**
   * A builder for a request to the given redirect URI.
   *
   * @param redirectUri the exact registered redirect URI
   * @return the builder
   */
  public static Builder builder(String redirectUri) {
    return new Builder(redirectUri);
  }

  /** Configures {@link AuthorizeOptions}. */
  public static final class Builder {
    private final String redirectUri;
    private @Nullable Scope scope;
    private final Map<String, String> params = new LinkedHashMap<>();
    private Presence<Long> maxAge = Presence.absent();
    private @Nullable String returnTo;
    private @Nullable Secret replacesSession;
    private @Nullable Boolean scopeForwarded;
    private @Nullable String origin;

    private Builder(String redirectUri) {
      this.redirectUri = redirectUri;
    }

    /**
     * The scope to request.
     *
     * @param scope the scope
     * @return this builder
     */
    public Builder scope(Scope scope) {
      this.scope = scope;
      return this;
    }

    /**
     * Adds a provider parameter, such as {@code prompt} or {@code login_hint}.
     *
     * @param name the parameter name
     * @param value the value
     * @return this builder
     */
    public Builder param(String name, String value) {
      params.put(name, value);
      return this;
    }

    /**
     * The {@code max_age} to request, in seconds; it requires the {@code openid} scope.
     *
     * @param seconds the largest acceptable authentication age
     * @return this builder
     */
    public Builder maxAge(long seconds) {
      this.maxAge = Presence.of(seconds);
      return this;
    }

    /**
     * The application URL to go to after the callback.
     *
     * @param returnTo the URL
     * @return this builder
     */
    public Builder returnTo(String returnTo) {
      this.returnTo = returnTo;
      return this;
    }

    /**
     * The session the callback should end when it opens the new one.
     *
     * @param session the session credential
     * @return this builder
     */
    public Builder replacesSession(Secret session) {
      this.replacesSession = session;
      return this;
    }

    /**
     * Records whether the browser chose the scope.
     *
     * @param forwarded whether the scope came from the browser
     * @return this builder
     */
    public Builder scopeForwarded(boolean forwarded) {
      this.scopeForwarded = forwarded;
      return this;
    }

    /**
     * Moves the authorization endpoint to {@code origin}, keeping its path and query, for one
     * client serving several origins (preview deployments, per-tenant hosts). The redirect URI is
     * the caller's, so pass one at the same origin, and give the same origin to {@link
     * DirectClient#callback(AuthRequestStorage, Secret, String, String, VerifyIssuerOptions)}: the
     * issuer moved to that origin is then accepted as {@code iss}. The origin is held to the
     * endpoint rule: {@code https}, or {@code http} to a literal loopback address when {@link
     * DirectClient.Builder#allowLoopbackHttp} is on.
     *
     * @param origin the origin, such as {@code https://preview-42.app.example}
     * @return this builder
     */
    public Builder origin(String origin) {
      this.origin = Objects.requireNonNull(origin, "origin");
      return this;
    }

    /**
     * The options.
     *
     * @return the options
     * @throws IllegalArgumentException when a parameter is invalid or reserved
     */
    public AuthorizeOptions build() {
      return new AuthorizeOptions(
          redirectUri, scope, params, maxAge, returnTo, replacesSession, scopeForwarded, origin);
    }
  }
}

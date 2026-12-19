package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A storage-free external sign-in for one provider: {@link #start} builds the provider's
 * authorization URL with fresh CSRF state (plus a PKCE verifier and nonce when the provider uses
 * them), and {@link #finish} checks the callback and has the provider redeem the code. The caller
 * keeps the {@link ExternalAuthTransient} between the two steps and decides what to do with the
 * profile.
 */
public final class ExternalAuthFlow {
  /** How long a sign-in attempt may take by default: ten minutes. */
  public static final Duration DEFAULT_MAX_TRANSIENT_AGE = Duration.ofMinutes(10);

  /** A callback carries each of these once; a repeat is a forged or mixed-up URL. */
  private static final List<String> REPEATABLE_NEVER =
      List.of("state", "code", "iss", "error", "error_description");

  private final ExternalProvider provider;
  private final Duration maxTransientAge;
  private final Clock clock;

  private ExternalAuthFlow(Builder builder) {
    this.provider = builder.provider;
    this.maxTransientAge = builder.maxTransientAge;
    this.clock = builder.clock;
  }

  /**
   * Starts configuring a flow for {@code provider}.
   *
   * @param provider the provider connector
   * @return the builder
   */
  public static Builder builder(ExternalProvider provider) {
    return new Builder(provider);
  }

  /**
   * The provider this flow drives.
   *
   * @return the provider
   */
  public ExternalProvider provider() {
    return provider;
  }

  /**
   * Begins a sign-in with the provider's default scopes.
   *
   * @param redirectUri the callback URL registered with the provider
   * @return the URL to redirect to and the state to keep
   * @throws ExternalAuthException {@code configuration} when the callback URI is not {@code https}
   *     (plain {@code http} only on a host written exactly {@code localhost}, {@code 127.0.0.1} or
   *     {@code [::1]}) or has user information or a fragment; or the provider's error building the
   *     URL, such as {@code configuration} when OIDC discovery fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception any other failure of the provider
   */
  public ExternalAuthStartResult start(String redirectUri) throws Exception {
    return start(redirectUri, ExternalAuthStart.DEFAULTS);
  }

  /**
   * Begins a sign-in: fresh state, plus a PKCE verifier and nonce when the provider uses them.
   *
   * @param redirectUri the callback URL registered with the provider
   * @param options the scopes and prompt
   * @return the URL to redirect to and the state to keep
   * @throws ExternalAuthException the provider's error building the URL, such as {@code
   *     configuration} when OIDC discovery fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception any other failure of the provider
   */
  public ExternalAuthStartResult start(String redirectUri, ExternalAuthStart options)
      throws Exception {
    Objects.requireNonNull(redirectUri, "redirectUri");
    Objects.requireNonNull(options, "options");
    if (!ExternalShared.isCallbackUri(redirectUri)) {
      throw new ExternalAuthException(
          provider.id(),
          ExternalAuthErrorCode.CONFIGURATION,
          "the callback URI must be https, or plain http on localhost, a *.localhost host,"
              + " 127.0.0.1 or [::1], with no user information or fragment.");
    }
    String state = Pkce.generateState();
    Secret codeVerifier = provider.usesPkce() ? Pkce.generateCodeVerifier() : null;
    String nonce = provider.usesNonce() ? Pkce.generateState() : null;
    List<String> requested = options.scopes();
    List<String> scopes = requested != null ? requested : provider.defaultScopes();
    String url =
        provider.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                redirectUri, state, codeVerifier, nonce, scopes, options.prompt()));
    return new ExternalAuthStartResult(
        url,
        new ExternalAuthTransient(
            state, codeVerifier, nonce, provider.id(), redirectUri, clock.millis()));
  }

  /**
   * Finishes a sign-in from the callback. {@code callback} is the callback URL, a path with its
   * query ({@code /cb?code=...}), or the query alone; for a {@code form_post} callback (Apple),
   * pass the request body. Checks the transient's provider and age (expired once it reaches the
   * lifetime), that no {@code state}, {@code code}, {@code iss}, {@code error} or {@code
   * error_description} repeats, the state (timing-safely), a provider error and the code, then has
   * the provider redeem the code.
   *
   * @param callback the callback URL, path and query, query, or form body
   * @param transientState the state {@link #start} returned
   * @return the verified, normalized profile
   * @throws ExternalAuthException {@code configuration} for a transient of another provider, {@code
   *     transient_expired}, {@code invalid_callback}, {@code state_mismatch}, {@code
   *     provider_error} for an error callback, or the provider's error
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception any other failure of the provider
   */
  public ExternalProfile finish(String callback, ExternalAuthTransient transientState)
      throws Exception {
    Objects.requireNonNull(callback, "callback");
    Objects.requireNonNull(transientState, "transientState");
    String id = provider.id();
    if (!transientState.provider().equals(id)) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "callback was given a transient started for provider \""
              + transientState.provider()
              + "\" — the app routed the callback to the wrong flow. Route each provider's"
              + " callback to the flow built with that provider.");
    }
    long now = clock.millis();
    if (transientState.createdAt() > now) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.TRANSIENT_EXPIRED,
          "sign-in attempt was started in the future, so its transient was not written by this"
              + " flow. Ask the user to start signing in again.");
    }
    if (now - transientState.createdAt() >= maxTransientAge.toMillis()) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.TRANSIENT_EXPIRED,
          "sign-in attempt expired ("
              + maxTransientAge.toMillis()
              + "ms or older). Ask the user to start signing in again.");
    }
    List<Map.Entry<String, String>> params = ExternalShared.callbackParams(callback);
    for (String name : REPEATABLE_NEVER) {
      if (params.stream().filter(p -> p.getKey().equals(name)).count() > 1) {
        throw new ExternalAuthException(
            id,
            ExternalAuthErrorCode.INVALID_CALLBACK,
            name.equals("iss")
                ? ExternalShared.DUPLICATE_ISS_PROBLEM + ". Ask the user to start again."
                : "callback repeats the \""
                    + name
                    + "\" parameter, so it is not one provider's answer. Ask the user to start"
                    + " again.");
      }
    }
    String state = first(params, "state");
    if (state == null || state.isEmpty()) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.INVALID_CALLBACK,
          "callback is missing the \"state\" parameter — the URL is not a provider callback, or"
              + " the provider dropped the state.");
    }
    if (!Crypto.timingSafeEqual(state, transientState.state())) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.STATE_MISMATCH,
          "callback \"state\" does not match this sign-in attempt — possible CSRF, or a"
              + " stale/mixed-up attempt. Ask the user to start again.");
    }
    String error = first(params, "error");
    if (error != null && !error.isEmpty()) {
      String description = first(params, "error_description");
      String quoted = ExternalShared.sanitizeProviderText(description == null ? "" : description);
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "provider returned an error on the callback: \""
              + ExternalShared.sanitizeProviderText(error)
              + "\""
              + (quoted.isEmpty() ? "" : " (" + quoted + ")")
              + ". \"access_denied\" means the user cancelled; \"redirect_uri_mismatch\" means"
              + " the redirectUri is not registered with the provider exactly as sent.");
    }
    String code = first(params, "code");
    if (code == null || code.isEmpty()) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.INVALID_CALLBACK,
          "callback is missing the \"code\" parameter.");
    }
    return provider.fetchProfile(
        new ExternalProfileInput(
            Secret.of(code),
            transientState.redirectUri(),
            transientState.codeVerifier(),
            transientState.nonce(),
            first(params, "iss")));
  }

  private static @Nullable String first(List<Map.Entry<String, String>> params, String name) {
    for (Map.Entry<String, String> param : params) {
      if (param.getKey().equals(name)) {
        return param.getValue();
      }
    }
    return null;
  }

  /** Configures an {@link ExternalAuthFlow}. */
  public static final class Builder {
    private final ExternalProvider provider;
    private Duration maxTransientAge = DEFAULT_MAX_TRANSIENT_AGE;
    private Clock clock = Clock.systemUTC();

    private Builder(ExternalProvider provider) {
      this.provider = Objects.requireNonNull(provider, "provider");
    }

    /**
     * Sets how long an attempt may take between start and callback (default ten minutes).
     *
     * @param maxTransientAge the lifetime, positive
     * @return this builder
     */
    public Builder maxTransientAge(Duration maxTransientAge) {
      Objects.requireNonNull(maxTransientAge, "maxTransientAge");
      if (maxTransientAge.toMillis() <= 0) {
        throw new IllegalArgumentException("maxTransientAge must be at least one millisecond");
      }
      this.maxTransientAge = maxTransientAge;
      return this;
    }

    /**
     * Sets the time source for attempt expiry (default the system clock).
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the flow.
     *
     * @return the flow
     */
    public ExternalAuthFlow build() {
      return new ExternalAuthFlow(this);
    }
  }
}

package com.udibo.oauth2.conformance;

import com.udibo.oauth2.ClientAuthMethod;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.identity.external.AppleClientSecretOptions;
import com.udibo.oauth2.identity.external.AppleProvider;
import com.udibo.oauth2.identity.external.AzpPolicy;
import com.udibo.oauth2.identity.external.ExternalAuthException;
import com.udibo.oauth2.identity.external.ExternalAuthFlow;
import com.udibo.oauth2.identity.external.ExternalAuthStart;
import com.udibo.oauth2.identity.external.ExternalAuthStartResult;
import com.udibo.oauth2.identity.external.ExternalAuthTransient;
import com.udibo.oauth2.identity.external.ExternalProfile;
import com.udibo.oauth2.identity.external.ExternalProvider;
import com.udibo.oauth2.identity.external.GithubProvider;
import com.udibo.oauth2.identity.external.MicrosoftProvider;
import com.udibo.oauth2.identity.external.OAuth2ProfileMapping;
import com.udibo.oauth2.identity.external.OAuth2Provider;
import com.udibo.oauth2.identity.external.OAuth2TokenResult;
import com.udibo.oauth2.identity.external.OidcProvider;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * The {@code external} setting and ops: one provider whose every request goes to a fake upstream
 * through {@link Rewriting}. Exports these ops call: {@code ExternalAuthFlow.start}, {@code
 * ExternalAuthFlow.finish}, {@code OidcProvider.builder}, {@code OidcProvider.google}, {@code
 * OAuth2Provider.builder}, {@code OAuth2Provider.discord}, {@code GithubProvider.builder}, {@code
 * AppleProvider.builder}.
 */
final class IdentityHarnessExternal {
  /** The {@code external} keys {@code configure} takes. */
  static final java.util.Set<String> CONFIG_KEYS =
      java.util.Set.of(
          "provider",
          "issuer",
          "client_id",
          "client_secret",
          "token_endpoint_auth_method",
          "scopes",
          "max_transient_age_ms",
          "upstream",
          "authorization_endpoint",
          "token_endpoint",
          "userinfo_endpoint",
          "require_iss",
          "uses_pkce",
          "scope_separator",
          "authorization_params",
          "audience",
          "azp",
          "team_id",
          "key_id",
          "private_key");

  /** An {@code external.*} op's error: the library's code and message. */
  static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    /** The code. */
    final String code;

    /** The library's message, unchanged. */
    final String text;

    Refused(ExternalAuthException error) {
      super(error.getMessage(), error);
      this.code = error.code().value();
      this.text = String.valueOf(error.getMessage());
    }
  }

  /**
   * Sends each {@code https://<host>} request to the fake upstream mapped for that host, with the
   * original host in {@code x-forwarded-host}, following no redirect. Any other URL is recorded and
   * refused, and the runner fails the scenario.
   */
  record Rewriting(Map<String, String> upstream, Consumer<String> unmapped, HttpTransport inner)
      implements HttpTransport {
    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      URI uri = request.uri();
      String host = uri.getRawAuthority();
      String target = "https".equals(uri.getScheme()) && host != null ? upstream.get(host) : null;
      if (target == null || host == null) {
        unmapped.accept(uri.toString());
        throw new HttpTransportException(
            HttpTransportException.Kind.REFUSED, "no fake upstream stands in for " + uri);
      }
      String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
      String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
      String base = target.endsWith("/") ? target.substring(0, target.length() - 1) : target;
      HttpRequest rewritten =
          HttpRequest.builder(request.method(), URI.create(base + path + query))
              .headers(request.headers())
              .header("x-forwarded-host", host)
              .body(request.body())
              .build();
      return inner.send(rewritten, limits);
    }
  }

  /** The configured flow, or what the library refused while building it, and the transients. */
  static final class ExternalState {
    private final @Nullable ExternalAuthFlow flow;
    private final @Nullable ExternalAuthException refused;
    private final ReentrantLock lock = new ReentrantLock();
    private final Map<String, Secret> transients = new HashMap<>();

    ExternalState(@Nullable ExternalAuthFlow flow, @Nullable ExternalAuthException refused) {
      this.flow = flow;
      this.refused = refused;
    }

    ExternalAuthFlow flow() throws Refused {
      ExternalAuthException error = refused;
      if (error != null) {
        throw new Refused(error);
      }
      return java.util.Objects.requireNonNull(flow);
    }

    String keep(Secret stored) {
      lock.lock();
      try {
        String handle = "transient-" + (transients.size() + 1);
        transients.put(handle, stored);
        return handle;
      } finally {
        lock.unlock();
      }
    }

    Secret stored(String handle) {
      lock.lock();
      try {
        Secret stored = transients.get(handle);
        if (stored == null) {
          throw new IdentityHarness.BadArgs("no transient " + handle);
        }
        return stored;
      } finally {
        lock.unlock();
      }
    }
  }

  private IdentityHarnessExternal() {}

  /** Builds the {@code external} setting, or throws {@link IdentityHarness.BadConfig}. */
  static ExternalState build(
      Map<String, @Nullable Object> config, Clock clock, Consumer<String> unmapped) {
    if (!(config.get("provider") instanceof String provider)) {
      throw new IdentityHarness.BadConfig("external.provider must be a string");
    }
    if (!(config.get("client_id") instanceof String clientId)) {
      throw new IdentityHarness.BadConfig("external.client_id must be a string");
    }
    Map<String, String> upstream = new LinkedHashMap<>();
    if (config.get("upstream") instanceof Map<?, ?> hosts) {
      for (Map.Entry<?, ?> entry : hosts.entrySet()) {
        if (!(entry.getValue() instanceof String url)) {
          throw new IdentityHarness.BadConfig("external.upstream values must be URLs");
        }
        upstream.put(String.valueOf(entry.getKey()), url);
      }
    } else if (config.get("upstream") != null) {
      throw new IdentityHarness.BadConfig("external.upstream must be an object");
    }
    HttpTransport http =
        new Rewriting(
            Map.copyOf(upstream),
            unmapped,
            SocketHttpTransport.builder().allowPrivateNetwork(true).build());
    @Nullable Secret clientSecret =
        config.get("client_secret") instanceof String secret ? Secret.of(secret) : null;
    @Nullable List<String> scopes = strings(config.get("scopes"));
    if (config.get("token_endpoint_auth_method") != null
        && !List.of("oidc", "oauth2").contains(provider)) {
      throw new IdentityHarness.BadConfig(
          "token_endpoint_auth_method goes with provider: oidc or oauth2");
    }
    ExternalProvider built;
    try {
      built =
          switch (provider) {
            case "oidc" -> oidc(config, clientId, clientSecret, scopes, clock, http);
            case "oauth2" -> oauth2(config, clientId, clientSecret, scopes, http);
            case "microsoft" -> {
              MicrosoftProvider.Builder builder =
                  MicrosoftProvider.builder(
                          text(config, "audience", "provider: microsoft needs audience"),
                          clientId,
                          required(clientSecret))
                      .transport(http)
                      .clock(clock);
              if (scopes != null) {
                builder.scopes(scopes);
              }
              yield builder.build();
            }
            case "google" -> google(config, clientId, clientSecret, scopes, clock, http);
            case "github" -> {
              GithubProvider.Builder github =
                  GithubProvider.builder(clientId, required(clientSecret)).transport(http);
              if (scopes != null) {
                github.scopes(scopes);
              }
              yield github.build();
            }
            case "discord" -> {
              OAuth2Provider.Builder discord =
                  OAuth2Provider.discord(clientId, required(clientSecret)).transport(http);
              if (scopes != null) {
                discord.scopes(scopes);
              }
              yield discord.build();
            }
            case "apple" -> apple(config, clientId, scopes, clock, http);
            default ->
                throw new IdentityHarness.BadConfig(
                    "external.provider " + provider + " is not served");
          };
    } catch (ExternalAuthException e) {
      return new ExternalState(null, e);
    }
    Duration maxAge = null;
    if (config.get("max_transient_age_ms") instanceof Number ms) {
      maxAge = Duration.ofMillis(ms.longValue());
    }
    ExternalAuthFlow.Builder flow = ExternalAuthFlow.builder(built).clock(clock);
    if (maxAge != null) {
      flow.maxTransientAge(maxAge);
    }
    return new ExternalState(flow.build(), null);
  }

  private static @Nullable List<String> strings(@Nullable Object value) {
    if (!(value instanceof List<?> list)) {
      return null;
    }
    List<String> names = new ArrayList<>();
    for (Object item : list) {
      names.add(String.valueOf(item));
    }
    return names;
  }

  private static Secret required(@Nullable Secret clientSecret) {
    if (clientSecret == null) {
      throw new IdentityHarness.BadConfig("external.client_secret goes with this provider");
    }
    return clientSecret;
  }

  private static String text(Map<String, @Nullable Object> config, String key, String why) {
    if (!(config.get(key) instanceof String value)) {
      throw new IdentityHarness.BadConfig(why);
    }
    return value;
  }

  private static @Nullable ClientAuthMethod authMethod(Map<String, @Nullable Object> config) {
    Object value = config.get("token_endpoint_auth_method");
    if (value == null) {
      return null;
    }
    for (ClientAuthMethod method : ClientAuthMethod.values()) {
      if (method.value().equals(value)) {
        return method;
      }
    }
    throw new IdentityHarness.BadConfig("token_endpoint_auth_method " + value + " is not served");
  }

  private static ExternalProvider oidc(
      Map<String, @Nullable Object> config,
      String clientId,
      @Nullable Secret clientSecret,
      @Nullable List<String> scopes,
      Clock clock,
      HttpTransport http)
      throws ExternalAuthException {
    String issuer = text(config, "issuer", "external.issuer goes with provider: oidc");
    OidcProvider.Builder builder =
        OidcProvider.builder(issuer, clientId).clock(clock).transport(http);
    if (clientSecret != null) {
      builder.clientSecret(clientSecret);
    }
    ClientAuthMethod method = authMethod(config);
    if (method != null) {
      builder.tokenEndpointAuthMethod(method);
    }
    if (scopes != null) {
      builder.scopes(scopes);
    }
    return builder.build();
  }

  private static ExternalProvider google(
      Map<String, @Nullable Object> config,
      String clientId,
      @Nullable Secret clientSecret,
      @Nullable List<String> scopes,
      Clock clock,
      HttpTransport http)
      throws ExternalAuthException {
    OidcProvider.Builder builder =
        OidcProvider.google(clientId, required(clientSecret)).clock(clock).transport(http);
    if (scopes != null) {
      builder.scopes(scopes);
    }
    Object azp = config.get("azp");
    if (azp != null) {
      AzpPolicy policy = null;
      for (AzpPolicy each : AzpPolicy.values()) {
        if (each.value().equals(azp)) {
          policy = each;
        }
      }
      if (policy == null) {
        throw new IdentityHarness.BadConfig("external.azp " + azp + " is not served");
      }
      builder.azp(policy);
    }
    return builder.build();
  }

  /** {@code provider: oauth2}: the generic connector with HARNESS.md's fixed profile mapper. */
  private static ExternalProvider oauth2(
      Map<String, @Nullable Object> config,
      String clientId,
      @Nullable Secret clientSecret,
      @Nullable List<String> scopes,
      HttpTransport http)
      throws ExternalAuthException {
    if (!(config.get("authorization_endpoint") instanceof String authorize)
        || !(config.get("token_endpoint") instanceof String token)) {
      throw new IdentityHarness.BadConfig(
          "provider: oauth2 needs authorization_endpoint and token_endpoint");
    }
    boolean requireIss = Boolean.TRUE.equals(config.get("require_iss"));
    if (requireIss && !(config.get("issuer") instanceof String)) {
      throw new IdentityHarness.BadConfig("require_iss goes with issuer");
    }
    OAuth2Provider.Builder builder =
        OAuth2Provider.builder("oauth2", "Example")
            .authorizationEndpoint(authorize)
            .tokenEndpoint(token)
            .client(clientId, clientSecret == null ? Secret.of("") : clientSecret)
            .scopes(scopes != null ? scopes : List.of("profile", "email"))
            .usesPkce(Boolean.TRUE.equals(config.get("uses_pkce")))
            .mapProfile(IdentityHarnessExternal::harnessProfile)
            .transport(http);
    ClientAuthMethod method = authMethod(config);
    if (method != null) {
      builder.tokenEndpointAuthMethod(method);
    }
    if (config.get("userinfo_endpoint") instanceof String userInfo) {
      builder.userInfoEndpoint(userInfo);
    }
    if (config.get("issuer") instanceof String issuer) {
      builder.issuer(issuer, requireIss);
    }
    if (config.get("scope_separator") instanceof String separator && !separator.isEmpty()) {
      builder.scopeSeparator(separator);
    }
    if (config.get("authorization_params") instanceof Map<?, ?> params) {
      for (Map.Entry<?, ?> entry : params.entrySet()) {
        builder.authorizationParam(
            String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
      }
    }
    return builder.build();
  }

  /** The largest integer JavaScript holds exactly, {@code Number.MAX_SAFE_INTEGER}. */
  private static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

  /**
   * HARNESS.md's fixed {@code provider: oauth2} mapper: the subject is {@code id} as a string, or a
   * safe integer's decimal text, else empty; string members copied; a boolean {@code
   * email_verified}, else false.
   */
  private static OAuth2ProfileMapping harnessProfile(
      Map<String, @Nullable Object> profile, OAuth2TokenResult tokens) {
    Object id = profile.get("id");
    String subject = "";
    if (id instanceof String text) {
      subject = text;
    } else if (id instanceof Long n && Math.abs(n) <= MAX_SAFE_INTEGER) {
      subject = Long.toString(n);
    }
    return new OAuth2ProfileMapping(
        subject,
        member(profile, "email"),
        Boolean.TRUE.equals(profile.get("email_verified")),
        member(profile, "name"),
        member(profile, "given_name"),
        member(profile, "family_name"),
        member(profile, "picture"));
  }

  private static @Nullable String member(Map<String, @Nullable Object> profile, String name) {
    return profile.get(name) instanceof String text ? text : null;
  }

  private static ExternalProvider apple(
      Map<String, @Nullable Object> config,
      String clientId,
      @Nullable List<String> scopes,
      Clock clock,
      HttpTransport http)
      throws ExternalAuthException {
    String why = "provider: apple needs team_id, key_id and private_key";
    AppleClientSecretOptions keys =
        AppleClientSecretOptions.builder(
                text(config, "team_id", why),
                text(config, "key_id", why),
                clientId,
                Secret.of(text(config, "private_key", why)))
            .clock(clock)
            .build();
    AppleProvider.Builder builder = AppleProvider.builder(keys).clock(clock).transport(http);
    if (scopes != null) {
      builder.scopes(scopes);
    }
    return builder.build();
  }

  private static ExternalState state(IdentityHarness.State st) {
    ExternalState external = st.external;
    if (external == null) {
      throw new IdentityHarness.BadArgs("configure external first");
    }
    return external;
  }

  private static String text(Map<String, @Nullable Object> args, String key) {
    if (!(args.get(key) instanceof String value)) {
      throw new IdentityHarness.BadArgs(key + " must be a string");
    }
    return value;
  }

  /** An authorization URL as scenarios read it: origin, path, and the query with lists. */
  static Map<String, @Nullable Object> splitUrl(String raw) {
    URI url = URI.create(raw);
    Map<String, @Nullable Object> query = new LinkedHashMap<>();
    String rawQuery = url.getRawQuery();
    if (rawQuery != null) {
      for (String pair : rawQuery.split("&", -1)) {
        if (pair.isEmpty()) {
          continue;
        }
        int equals = pair.indexOf('=');
        String key = decode(equals < 0 ? pair : pair.substring(0, equals));
        String value = equals < 0 ? "" : decode(pair.substring(equals + 1));
        Object existing = query.get(key);
        if (existing == null) {
          query.put(key, value);
        } else if (existing instanceof List<?> list) {
          List<Object> values = new ArrayList<>(list);
          values.add(value);
          query.put(key, values);
        } else {
          query.put(key, List.of(existing, value));
        }
      }
    }
    int port = url.getPort();
    String origin = url.getScheme() + "://" + url.getHost() + (port < 0 ? "" : ":" + port);
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("origin", origin);
    out.put("path", url.getRawPath());
    out.put("query", query);
    return out;
  }

  private static String decode(String text) {
    return URLDecoder.decode(text, StandardCharsets.UTF_8);
  }

  /** Callback parameters as a query string, a list value repeating the name. */
  static String callbackQuery(Map<String, @Nullable Object> params) {
    StringBuilder out = new StringBuilder();
    for (Map.Entry<String, @Nullable Object> entry : params.entrySet()) {
      List<?> values = entry.getValue() instanceof List<?> list ? list : List.of(entry.getValue());
      for (Object value : values) {
        if (!(value instanceof String text)) {
          throw new IdentityHarness.BadArgs("params must map names to strings or lists of strings");
        }
        if (out.length() > 0) {
          out.append('&');
        }
        out.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
            .append('=')
            .append(URLEncoder.encode(text, StandardCharsets.UTF_8));
      }
    }
    return out.toString();
  }

  static @Nullable Object start(IdentityHarness.State st, Map<String, @Nullable Object> a)
      throws Exception {
    ExternalState external = state(st);
    ExternalAuthStart options = ExternalAuthStart.DEFAULTS;
    List<String> scopes = strings(a.get("scopes"));
    if (scopes != null) {
      options = options.withScopes(scopes);
    }
    if (a.get("prompt") instanceof String prompt) {
      options = options.withPrompt(prompt);
    }
    ExternalAuthStartResult started;
    try {
      started = external.flow().start(text(a, "redirect_uri"), options);
    } catch (ExternalAuthException e) {
      throw new Refused(e);
    }
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("url", splitUrl(started.url()));
    out.put("transient", external.keep(started.transientState().toJson()));
    return out;
  }

  static @Nullable Object finish(IdentityHarness.State st, Map<String, @Nullable Object> a)
      throws Exception {
    ExternalState external = state(st);
    ExternalAuthFlow flow = external.flow();
    if (!(a.get("params") instanceof Map<?, ?> rawParams)) {
      throw new IdentityHarness.BadArgs("params must be an object");
    }
    @SuppressWarnings("unchecked")
    Map<String, @Nullable Object> params = (Map<String, @Nullable Object>) rawParams;
    ExternalAuthTransient transientState =
        ExternalAuthTransient.fromJson(external.stored(text(a, "transient")));
    ExternalProfile profile;
    try {
      profile = flow.finish(callbackQuery(params), transientState);
    } catch (ExternalAuthException e) {
      throw new Refused(e);
    }
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("provider", profile.provider());
    out.put("subject", profile.subject());
    out.put("email", profile.email());
    out.put("email_verified", profile.emailVerified());
    out.put("name", profile.name());
    out.put("given_name", profile.givenName());
    out.put("family_name", profile.familyName());
    out.put("picture", profile.picture());
    out.put("raw", profile.raw());
    return out;
  }

  static @Nullable Object alterTransient(
      IdentityHarness.State st, Map<String, @Nullable Object> a) {
    ExternalState external = state(st);
    Secret stored = external.stored(text(a, "transient"));
    if (!(a.get("set") instanceof Map<?, ?> set)) {
      throw new IdentityHarness.BadArgs("set must be an object");
    }
    Map<String, @Nullable Object> fields =
        new LinkedHashMap<>(Json.parseObject(stored.expose().getBytes(StandardCharsets.UTF_8)));
    for (Map.Entry<?, ?> entry : set.entrySet()) {
      fields.put(String.valueOf(entry.getKey()), entry.getValue());
    }
    return Map.of("transient", external.keep(Secret.of(Json.write(fields))));
  }

  /** The error answer of a refused {@code external.*} op. */
  static Map<String, @Nullable Object> errorJson(Refused refused) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("code", refused.code);
    out.put("message", refused.text);
    return out;
  }
}

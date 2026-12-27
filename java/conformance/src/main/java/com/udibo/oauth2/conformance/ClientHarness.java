package com.udibo.oauth2.conformance;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.udibo.oauth2.AuthorizeOptions;
import com.udibo.oauth2.ClientAuthMethod;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.DeviceAuthorizationResponse;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.DpopKey;
import com.udibo.oauth2.MemoryAuthRequestStorage;
import com.udibo.oauth2.MemoryClientCredentialStore;
import com.udibo.oauth2.ResourceResponse;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import com.udibo.oauth2.VerifyIssuerOptions;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * The conformance client harness (conformance/HARNESS.md, "Client harness control API"): a {@link
 * DirectClient} driven over HTTP by the conformance runner.
 */
public final class ClientHarness {
  private static final long DEFAULT_CLOCK = 1767225600L;
  private static final int MAX_CONTROL_BODY_BYTES = 1 << 20;

  /** The injected clock: it moves only on control calls. */
  static final class HarnessClock extends Clock {
    volatile Instant now = Instant.ofEpochSecond(DEFAULT_CLOCK);

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /** A local failure the harness reports as {@code client_error}. */
  static final class Local extends Exception {
    private static final long serialVersionUID = 1L;

    Local(String message) {
      super(message);
    }
  }

  private record Session(
      DirectClient client, MemoryAuthRequestStorage storage, Secret binding, String redirectUri) {}

  private final ReentrantLock lock = new ReentrantLock();
  private HarnessClock clock = new HarnessClock();
  private @Nullable Session session;
  private @Nullable ClientToken token;

  private ClientHarness() {}

  /**
   * Starts the harness.
   *
   * @param args {@code --port <n>} and {@code --exit-with-stdin}
   * @throws IOException when the server cannot start
   */
  public static void main(String[] args) throws IOException {
    HarnessProcess process = HarnessProcess.parse(args);
    ClientHarness harness = new ClientHarness();
    HttpServer server =
        HttpServer.create(
            new InetSocketAddress(InetAddress.getLoopbackAddress(), process.port()), 0);
    server.createContext("/", harness::handle);
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    server.start();
    process.listening("http://127.0.0.1:" + server.getAddress().getPort());
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getPath();
      if (path.equals("/__conformance/info")) {
        reply(exchange, 200, Map.of("language", "java", "role", "client"));
        return;
      }
      if (!exchange.getRequestMethod().equals("POST")) {
        reply(exchange, 405, error("invalid_request", "control requests are POST"));
        return;
      }
      Map<String, @Nullable Object> body = readBody(exchange.getRequestBody());
      lock.lock();
      try {
        if (path.equals("/__conformance/clock")) {
          moveClock(exchange, body);
          return;
        }
        if (!path.startsWith("/__conformance/client/")) {
          reply(exchange, 404, error("not_found", "no such control path"));
          return;
        }
        try {
          reply(exchange, 200, run(path.substring("/__conformance/client/".length()), body));
        } catch (UpstreamOAuth2Exception e) {
          reply(exchange, 400, error(code(e), String.valueOf(e.getMessage())));
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          reply(exchange, 400, error("client_error", "interrupted"));
        } catch (Exception e) {
          reply(exchange, 400, error("client_error", String.valueOf(e.getMessage())));
        }
      } finally {
        lock.unlock();
      }
    }
  }

  private void moveClock(HttpExchange exchange, Map<String, @Nullable Object> body)
      throws IOException {
    if (body.get("set") instanceof Long set) {
      clock.now = Instant.ofEpochSecond(set);
    } else if (body.get("advance") instanceof Long advance && advance > 0) {
      clock.now = clock.now.plusSeconds(advance);
    } else {
      reply(exchange, 400, error("invalid_request", "send set or a positive advance"));
      return;
    }
    reply(exchange, 200, Map.of("now", clock.now.getEpochSecond()));
  }

  /** The OAuth code, or {@code client_error} for a refused address or a timeout. */
  private static String code(UpstreamOAuth2Exception e) {
    for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
      if (cause instanceof HttpTransportException t
          && (t.kind() == HttpTransportException.Kind.REFUSED
              || t.kind() == HttpTransportException.Kind.TIMEOUT)) {
        return "client_error";
      }
    }
    return e.code().value();
  }

  private Map<String, @Nullable Object> run(String command, Map<String, @Nullable Object> body)
      throws Exception {
    switch (command) {
      case "reset" -> {
        clock = new HarnessClock();
        session = null;
        token = null;
        return Map.of();
      }
      case "configure" -> {
        session = configure(body);
        token = null;
        return Map.of();
      }
      default -> {}
    }
    Session current = session;
    if (current == null) {
      throw new Local("configure first");
    }
    return switch (command) {
      case "authorize" -> authorize(current, body);
      case "callback" -> {
        String url = text(body, "url");
        token =
            current
                .client()
                .callback(current.storage(), current.binding(), current.redirectUri(), url)
                .token();
        yield tokenResponse();
      }
      case "refresh" -> {
        ClientToken held = requireToken();
        Secret refresh = held.refreshToken();
        if (refresh == null) {
          throw new Local("no refresh_token held");
        }
        Object scope = body.get("scope");
        token =
            current
                .client()
                .refresh(
                    refresh,
                    scope instanceof String s ? Scope.parse(s) : null,
                    VerifyIssuerOptions.DEFAULTS,
                    held.idToken());
        yield tokenResponse();
      }
      case "logout" -> {
        var store = new MemoryClientCredentialStore();
        var session =
            current
                .client()
                .openSession(
                    key -> {
                      var lease = store.acquire(key);
                      if (token != null) {
                        lease.replace(token);
                        token = null;
                      }
                      return lease;
                    },
                    "harness");
        session.logout();
        yield Map.of("cleared", session.readToken() == null);
      }
      case "revoke" -> {
        ClientToken held = requireToken();
        boolean refresh = "refresh_token".equals(body.get("token_type_hint"));
        Secret value = refresh ? held.refreshToken() : held.accessToken();
        if (value == null) {
          throw new Local("no refresh_token held");
        }
        current
            .client()
            .revoke(value, refresh ? TokenTypeHint.REFRESH_TOKEN : TokenTypeHint.ACCESS_TOKEN);
        yield Map.of();
      }
      case "request" -> resourceRequest(current, body);
      case "device_authorize" -> {
        Object scope = body.get("scope");
        DeviceAuthorizationResponse started =
            current
                .client()
                .startDeviceAuthorization(scope instanceof String s ? Scope.parse(s) : null);
        Map<String, @Nullable Object> result = new LinkedHashMap<>();
        result.put("device_code", started.deviceCode().expose());
        result.put("user_code", started.userCode().expose());
        result.put("verification_uri", started.verificationUri());
        if (started.verificationUriComplete() != null) {
          result.put("verification_uri_complete", started.verificationUriComplete().expose());
        }
        result.put(
            "expires_in", Duration.between(clock.instant(), started.expiresAt()).toSeconds());
        result.put("interval", started.interval().toSeconds());
        yield result;
      }
      case "device_poll" -> {
        long interval = body.get("interval") instanceof Long seconds ? seconds : 5;
        token =
            current
                .client()
                .pollDeviceToken(
                    Secret.of(text(body, "device_code")), Duration.ofSeconds(interval), null);
        yield tokenResponse();
      }
      default -> throw new Local("no client command " + command);
    };
  }

  private Session configure(Map<String, @Nullable Object> body) throws Local {
    String method = body.get("token_endpoint_auth_method") instanceof String m ? m : null;
    String secret = body.get("client_secret") instanceof String s && !s.isEmpty() ? s : null;
    DirectClient.Builder builder =
        DirectClient.builder(text(body, "client_id"))
            .issuer(text(body, "issuer"))
            .clock(clock)
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(!Boolean.FALSE.equals(body.get("allow_private_network")));
    if (secret != null) {
      builder.clientSecret(Secret.of(secret));
    }
    if (method != null) {
      builder.tokenEndpointAuthMethod(
          switch (method) {
            case "client_secret_basic" -> ClientAuthMethod.CLIENT_SECRET_BASIC;
            case "client_secret_post" -> ClientAuthMethod.CLIENT_SECRET_POST;
            case "none" -> ClientAuthMethod.NONE;
            default ->
                throw new Local(
                    "token_endpoint_auth_method " + method + " is not supported by DirectClient");
          });
    }
    if (body.get("endpoints") instanceof Map<?, ?> endpoints) {
      for (Map.Entry<?, ?> entry : endpoints.entrySet()) {
        String name =
            switch (String.valueOf(entry.getKey())) {
              case "authorization" -> "authorization_endpoint";
              case "token" -> "token_endpoint";
              case "jwks" -> "jwks_uri";
              case "device_authorization" -> "device_authorization_endpoint";
              default -> throw new Local("endpoint " + entry.getKey() + " is not supported");
            };
        if (!(entry.getValue() instanceof String url)) {
          throw new Local("endpoint " + entry.getKey() + " must be a URL");
        }
        builder.endpoint(name, url);
      }
    }
    if (body.get("timeout_ms") instanceof Long timeout) {
      builder.requestTimeout(Duration.ofMillis(timeout));
    }
    if (Boolean.TRUE.equals(body.get("dpop"))) {
      builder.dpopKey(DpopKey.generate());
    }
    String redirectUri =
        body.get("redirect_uri") instanceof String r ? r : "https://rp.example/callback";
    return new Session(
        builder.build(),
        MemoryAuthRequestStorage.builder().clock(clock).build(),
        Secret.of(Crypto.randomToken()),
        redirectUri);
  }

  private static Map<String, @Nullable Object> authorize(
      Session current, Map<String, @Nullable Object> body) throws Exception {
    AuthorizeOptions.Builder options = AuthorizeOptions.builder(current.redirectUri());
    if (body.get("scope") instanceof String scope) {
      options.scope(Scope.parse(scope));
    }
    if (body.get("extra") instanceof Map<?, ?> extra) {
      for (Map.Entry<?, ?> entry : extra.entrySet()) {
        Object value = entry.getValue();
        options.param(
            String.valueOf(entry.getKey()), value instanceof String s ? s : Json.write(value));
      }
    }
    String url = current.client().authorize(current.storage(), current.binding(), options.build());
    return Map.of("url", url);
  }

  private ClientToken requireToken() throws Local {
    ClientToken held = token;
    if (held == null) {
      throw new Local("no token held");
    }
    return held;
  }

  private Map<String, @Nullable Object> tokenResponse() throws Local {
    ClientToken held = requireToken();
    Map<String, @Nullable Object> result = new LinkedHashMap<>();
    result.put("access_token", held.accessToken().expose());
    result.put("token_type", held.tokenType());
    if (held.scope() != null) {
      result.put("scope", held.scope().toString());
    }
    if (held.idToken() != null) {
      result.put("id_token", held.idToken().expose());
    }
    if (held.expiresAt() != null) {
      result.put("expires_at", held.expiresAt().getEpochSecond());
    }
    if (held.refreshToken() != null) {
      result.put("refresh_token", held.refreshToken().expose());
    }
    return result;
  }

  private Map<String, @Nullable Object> resourceRequest(
      Session current, Map<String, @Nullable Object> body) throws Exception {
    String method = body.get("method") instanceof String m ? m : "GET";
    URI uri = URI.create(text(body, "url"));
    HttpRequest.Builder request = HttpRequest.builder(method, uri);
    if (body.containsKey("body")) {
      request
          .header("Content-Type", "application/json")
          .body(Json.write(body.get("body")).getBytes(StandardCharsets.UTF_8));
    }
    String origin = uri.getScheme() + "://" + uri.getRawAuthority();
    ResourceResponse result =
        current.client().sendResourceWithRefresh(request.build(), origin, requireToken());
    token = result.token();
    HttpResponse response = result.response();
    String text = response.bodyText();
    Object parsed;
    if (text.isEmpty()) {
      parsed = null;
    } else {
      try {
        parsed = Json.parse(text);
      } catch (IllegalArgumentException e) {
        parsed = text;
      }
    }
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("status", (long) response.status());
    out.put("headers", headerObject(response.headers()));
    out.put("body", parsed);
    return out;
  }

  /** Lowercase names, a repeated field joined with {@code ", "}, as fetch lists them. */
  private static Map<String, Object> headerObject(HttpHeaders headers) {
    Map<String, Object> object = new TreeMap<>();
    for (HttpHeaders.Field field : headers.fields()) {
      String name = field.name().toLowerCase(java.util.Locale.ROOT);
      object.merge(name, field.value(), (a, b) -> a + ", " + b);
    }
    return object;
  }

  private static String text(Map<String, @Nullable Object> body, String name) throws Local {
    if (!(body.get(name) instanceof String value) || value.isEmpty()) {
      throw new Local(name + " is required");
    }
    return value;
  }

  private static Map<String, @Nullable Object> error(String code, String description) {
    Map<String, @Nullable Object> map = new LinkedHashMap<>();
    map.put("error", code);
    map.put("error_description", description);
    return map;
  }

  private static Map<String, @Nullable Object> readBody(InputStream in) throws IOException {
    byte[] bytes = in.readNBytes(MAX_CONTROL_BODY_BYTES + 1);
    if (bytes.length == 0 || bytes.length > MAX_CONTROL_BODY_BYTES) {
      return new LinkedHashMap<>();
    }
    try {
      return Json.parseObject(bytes);
    } catch (IllegalArgumentException e) {
      return new LinkedHashMap<>();
    }
  }

  private static void reply(HttpExchange exchange, int status, Map<String, ?> body)
      throws IOException {
    byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, bytes.length);
    exchange.getResponseBody().write(bytes);
  }
}

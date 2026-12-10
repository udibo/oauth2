package com.udibo.oauth2.conformance;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.MemoryAuthRequestStorage;
import com.udibo.oauth2.MemoryDpopReplayStore;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.BackchannelLogout;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffCookieOptions;
import com.udibo.oauth2.bff.CookieOptions;
import com.udibo.oauth2.bff.CsrfOptions;
import com.udibo.oauth2.bff.EncryptedCookieAuthRequestStorage;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;
import com.udibo.oauth2.bff.LogoutCriteria;
import com.udibo.oauth2.bff.LogoutTokenVerifier;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.ProxyOptions;
import com.udibo.oauth2.bff.SameSite;
import com.udibo.oauth2.bff.SessionStore;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import com.udibo.oauth2.servlet.BffProxyServlet;
import com.udibo.oauth2.servlet.BffServlet;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.jspecify.annotations.Nullable;

/**
 * The conformance BFF harness (conformance/HARNESS.md, "BFF harness control API"): a {@link Bff}
 * over a {@link DirectClient}, served by {@link BffServlet} and {@link BffProxyServlet} in an
 * embedded Tomcat, as an application would serve them.
 */
public final class BffHarness {
  private static final int MAX_CONTROL_BODY_BYTES = 1 << 20;
  private static final Secret COOKIE_SECRET =
      Secret.of("conformance-bff-cookie-secret-0123456789abcdef");
  private static final String BACKCHANNEL_LOGOUT_EVENT =
      "http://schemas.openid.net/event/backchannel-logout";
  private static final Set<String> FIELDS =
      Set.of(
          "issuer",
          "client_id",
          "client_secret",
          "scope",
          "origin",
          "api_prefix",
          "api_upstream",
          "default_return_to",
          "refresh_skew_seconds",
          "cookie",
          "csrf",
          "session_store",
          "rp_initiated_logout",
          "backchannel_logout",
          "resolve_user");

  /** A configured BFF and the servlets that serve it. */
  private record Built(
      BffServlet routes, @Nullable String apiPrefix, @Nullable BffProxyServlet api) {}

  /** A configuration the harness cannot honour. */
  static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    Refused(String message) {
      super(message);
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private volatile ClientHarness.HarnessClock clock = new ClientHarness.HarnessClock();
  private volatile @Nullable Built current;
  private String origin = "";

  private BffHarness() {}

  /**
   * Starts the harness.
   *
   * @param args {@code --port <n>} and {@code --exit-with-stdin}
   * @throws Exception when the server cannot start
   */
  public static void main(String[] args) throws Exception {
    int port = 0;
    boolean exitWithStdin = false;
    for (int i = 0; i < args.length; i++) {
      if (args[i].equals("--port") && i + 1 < args.length) {
        port = Integer.parseInt(args[++i]);
      } else if (args[i].equals("--exit-with-stdin")) {
        exitWithStdin = true;
      }
    }
    BffHarness harness = new BffHarness();
    Tomcat tomcat = new Tomcat();
    tomcat.setBaseDir(Files.createTempDirectory("bff-harness").toString());
    Connector connector = new Connector();
    connector.setPort(port);
    connector.setProperty("address", "127.0.0.1");
    tomcat.setConnector(connector);
    Context context = tomcat.addContext("", null);
    Tomcat.addServlet(context, "harness", new HarnessServlet(harness)).addMapping("/*");
    tomcat.start();
    harness.origin = "http://127.0.0.1:" + connector.getLocalPort();
    System.out.println("Listening on " + harness.origin);
    System.out.flush();
    if (exitWithStdin) {
      Thread.ofVirtual()
          .start(() -> {
            try {
              while (System.in.read() >= 0) {
                // keep reading until the runner closes standard input
              }
            } catch (IOException e) {
              // fall through to exit
            }
            System.exit(0);
          });
    }
    tomcat.getServer().await();
  }

  /** Routes the control API and the BFF's servlets. */
  static final class HarnessServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    /** The harness; never serialized. */
    private final transient BffHarness harness;

    HarnessServlet(BffHarness harness) {
      this.harness = harness;
    }

    @Override
    protected void service(HttpServletRequest request, HttpServletResponse response)
        throws ServletException, IOException {
      harness.handle(request, response);
    }
  }

  private void handle(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    String path = request.getRequestURI();
    if (path.equals("/__conformance/info")) {
      reply(response, 200, Map.of("language", "java", "role", "bff"));
      return;
    }
    if (path.startsWith("/__conformance/")) {
      control(request, response, path);
      return;
    }
    Built built = current;
    if (built == null) {
      reply(response, 503, Map.of("error", "not_seeded"));
      return;
    }
    BffProxyServlet api = built.api();
    String prefix = built.apiPrefix();
    if (api != null && prefix != null && path.startsWith(prefix + "/")) {
      api.service(request, response);
      return;
    }
    built.routes().service(request, response);
  }

  private void control(HttpServletRequest request, HttpServletResponse response, String path)
      throws IOException {
    if (!request.getMethod().equals("POST")) {
      reply(response, 405, error("control requests are POST"));
      return;
    }
    byte[] bytes = request.getInputStream().readNBytes(MAX_CONTROL_BODY_BYTES + 1);
    Map<String, @Nullable Object> body;
    try {
      if (bytes.length > MAX_CONTROL_BODY_BYTES) {
        throw new IllegalArgumentException("too large");
      }
      body = bytes.length == 0 ? new LinkedHashMap<>() : Json.parseObject(bytes);
    } catch (RuntimeException e) {
      reply(response, 400, error("the body must be a JSON object"));
      return;
    }
    lock.lock();
    try {
      switch (path) {
        case "/__conformance/clock" -> {
          ClientHarness.HarnessClock now = clock;
          if (body.get("set") instanceof Long set) {
            now.now = Instant.ofEpochSecond(set);
          } else if (body.get("advance") instanceof Long advance && advance > 0) {
            now.now = now.now.plusSeconds(advance);
          } else {
            reply(response, 400, error("send set or a positive advance"));
            return;
          }
          reply(response, 200, Map.of("now", now.now.getEpochSecond()));
        }
        case "/__conformance/bff/reset" -> {
          clock = new ClientHarness.HarnessClock();
          current = null;
          response.setStatus(204);
        }
        case "/__conformance/bff/configure" -> {
          try {
            current = build(body);
          } catch (Refused | RuntimeException e) {
            reply(response, 400, error("configure: " + e.getMessage()));
            return;
          }
          response.setStatus(204);
        }
        default -> response.setStatus(404);
      }
    } finally {
      lock.unlock();
    }
  }

  private Built build(Map<String, @Nullable Object> body) throws Refused {
    for (String key : body.keySet()) {
      if (!FIELDS.contains(key)) {
        throw new Refused("unknown field " + key);
      }
    }
    ClientHarness.HarnessClock now = clock;
    String issuer = required(body, "issuer");
    String clientId = required(body, "client_id");
    String configuredOrigin = text(body, "origin");
    String bffOrigin = configuredOrigin == null ? origin : originOf(configuredOrigin, "origin");
    List<String> origins = new ArrayList<>();
    origins.add(originOf(issuer, "issuer"));
    String upstream = text(body, "api_upstream");
    if (upstream != null) {
      origins.add(originOf(upstream, "api_upstream"));
    }
    HttpTransport transport = new AllowListed(origins);

    DirectClient.Builder client =
        DirectClient.builder(clientId)
            .issuer(issuer)
            .clock(now)
            .allowLoopbackHttp(true)
            .transport(transport);
    String secret = text(body, "client_secret");
    if (secret != null && !secret.isEmpty()) {
      client.clientSecret(Secret.of(secret));
    }
    DirectClient direct = client.build();

    SessionStore sessions;
    AuthRequestStorageFactory pending;
    String store = text(body, "session_store");
    switch (store == null ? "memory" : store) {
      case "memory" -> {
        sessions = MemorySessionStore.builder().clock(now).build();
        pending =
            AuthRequestStorageFactory.of(MemoryAuthRequestStorage.builder().clock(now).build());
      }
      case "cookie" -> {
        sessions =
            EncryptedCookieSessionStore.builder(COOKIE_SECRET)
                .keyContext(bffOrigin)
                .clock(now)
                .build();
        pending =
            EncryptedCookieAuthRequestStorage.builder(COOKIE_SECRET)
                .keyContext(bffOrigin)
                .clock(now)
                .build();
      }
      default -> throw new Refused("session_store " + store + " is not memory or cookie");
    }

    Bff.Builder bff =
        Bff.builder(direct, bffOrigin + "/auth/callback", sessions, pending).clock(now);
    Map<String, @Nullable Object> cookie = object(body, "cookie", Set.of("same_site", "secure"));
    if (cookie != null) {
      CookieOptions options = CookieOptions.DEFAULTS;
      if (cookie.get("secure") != null) {
        options = options.withSecure(bool(cookie, "secure"));
      }
      String sameSite = text(cookie, "same_site");
      if (sameSite != null) {
        options =
            options.withSameSite(
                switch (sameSite) {
                  case "Strict" -> SameSite.STRICT;
                  case "Lax" -> SameSite.LAX;
                  case "None" -> SameSite.NONE;
                  default ->
                      throw new Refused(
                          "cookie.same_site " + sameSite + " is not Strict, Lax or None");
                });
      }
      bff.cookie(BffCookieOptions.DEFAULTS.withCookie(options));
    }
    Map<String, @Nullable Object> csrf = object(body, "csrf", Set.of("enabled"));
    if (csrf != null && csrf.get("enabled") != null) {
      bff.csrf(bool(csrf, "enabled") ? CsrfOptions.DEFAULTS : CsrfOptions.DISABLED);
    }
    if (body.get("rp_initiated_logout") != null) {
      bff.rpInitiatedLogout(bool(body, "rp_initiated_logout"));
    }
    String scope = text(body, "scope");
    if (scope != null) {
      bff.scope(scope);
    }
    String returnTo = text(body, "default_return_to");
    if (returnTo != null) {
      bff.defaultReturnTo(returnTo);
    }
    if (body.get("refresh_skew_seconds") != null) {
      bff.refreshSkew(Duration.ofSeconds(number(body, "refresh_skew_seconds")));
    }
    Map<String, @Nullable Object> resolve = object(body, "resolve_user", Set.of("sub"));
    if (resolve != null) {
      String resolvedSub = text(resolve, "sub");
      if (resolvedSub == null || resolvedSub.isEmpty()) {
        throw new Refused("resolve_user.sub must be a non-empty string");
      }
      bff.resolveUser((tokens, claims) -> Map.<String, @Nullable Object>of("sub", resolvedSub));
    }
    Map<String, @Nullable Object> backchannel =
        object(body, "backchannel_logout", Set.of("max_body_bytes", "replay"));
    if (backchannel != null) {
      LogoutTokenVerifier verifier =
          new HarnessLogoutTokenVerifier(direct, transport, issuer, clientId, now);
      BackchannelLogout logout = BackchannelLogout.of(verifier);
      if (backchannel.get("max_body_bytes") != null) {
        logout =
            new BackchannelLogout(verifier, Math.toIntExact(number(backchannel, "max_body_bytes")));
      }
      if (backchannel.get("replay") != null && bool(backchannel, "replay")) {
        logout = logout.withReplayStore(MemoryDpopReplayStore.builder().clock(now).build());
      }
      bff.backchannelLogout(logout);
    }
    Bff built = bff.build();
    BffProxyServlet api = null;
    String prefix = null;
    if (upstream != null) {
      String configuredPrefix = text(body, "api_prefix");
      prefix = configuredPrefix == null ? "/api" : configuredPrefix;
      while (prefix.endsWith("/")) {
        prefix = prefix.substring(0, prefix.length() - 1);
      }
      api =
          new BffProxyServlet(
              built.proxy(
                  upstream,
                  ProxyOptions.DEFAULTS.withStripPrefix(prefix).withTransport(transport)));
    } else if (body.get("api_prefix") != null) {
      throw new Refused("api_prefix needs api_upstream");
    }
    return new Built(new BffServlet(built), prefix, api);
  }

  /**
   * Reaches the configured issuer and upstream origins on loopback, and holds every other request
   * to the default transport's private-network refusal.
   */
  private static final class AllowListed implements HttpTransport {
    private final List<String> origins;
    private final HttpTransport open =
        SocketHttpTransport.builder().allowPrivateNetwork(true).build();
    private final HttpTransport guarded = SocketHttpTransport.create();

    AllowListed(List<String> origins) {
      this.origins = List.copyOf(origins);
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      String target = originOrNull(request.uri());
      return target != null && origins.contains(target)
          ? open.send(request, limits)
          : guarded.send(request, limits);
    }
  }

  /**
   * The contract verifier conformance/HARNESS.md names: the signature against the issuer's
   * published keys, then {@code iss}, {@code aud}, {@code iat}, {@code exp}, the back-channel
   * logout event and no {@code nonce}.
   */
  private record HarnessLogoutTokenVerifier(
      DirectClient client,
      HttpTransport transport,
      String issuer,
      String clientId,
      ClientHarness.HarnessClock clock)
      implements LogoutTokenVerifier {
    @Override
    public @Nullable LogoutCriteria verifyLogoutToken(String logoutToken) throws Exception {
      Map<String, @Nullable Object> claims = verified(logoutToken);
      if (claims == null) {
        return null;
      }
      boolean audience =
          switch (claims.get("aud")) {
            case String aud -> aud.equals(clientId);
            case List<?> auds -> auds.contains(clientId);
            case null, default -> false;
          };
      boolean event =
          claims.get("events") instanceof Map<?, ?> events
              && events.containsKey(BACKCHANNEL_LOGOUT_EVENT);
      boolean valid =
          issuer.equals(claims.get("iss"))
              && audience
              && event
              && claims.get("iat") instanceof Number
              && claims.get("exp") instanceof Number
              && !claims.containsKey("nonce");
      if (!valid) {
        return null;
      }
      return new LogoutCriteria(
          claims.get("sub") instanceof String sub ? sub : null,
          claims.get("sid") instanceof String sid ? sid : null);
    }

    private @Nullable Map<String, @Nullable Object> verified(String token) throws Exception {
      if (!(client.discover().get("jwks_uri") instanceof String jwksUri)) {
        return null;
      }
      HttpResponse response =
          transport.send(
              HttpRequest.get(URI.create(jwksUri)), new HttpLimits(Duration.ofSeconds(5), 1 << 20));
      if (response.status() < 200 || response.status() > 299) {
        return null;
      }
      if (!(Json.parseObject(response.body()).get("keys") instanceof List<?> keys)) {
        return null;
      }
      for (Object key : keys) {
        if (!(key instanceof Map<?, ?> jwk)) {
          continue;
        }
        Jwk.JwsKey publicKey;
        try {
          @SuppressWarnings("unchecked")
          Map<String, @Nullable Object> fields = (Map<String, @Nullable Object>) jwk;
          publicKey = Jwk.importPublic(fields);
        } catch (RuntimeException e) {
          continue;
        }
        Optional<Jws.Verified> verified =
            Jws.verify(token, publicKey, clock.instant(), Duration.ZERO);
        if (verified.isPresent()) {
          return verified.get().payload();
        }
      }
      return null;
    }
  }

  private static @Nullable String originOrNull(URI uri) {
    String scheme = uri.getScheme();
    String host = uri.getHost();
    if (scheme == null || host == null) {
      return null;
    }
    int port = uri.getPort();
    String lower = scheme.toLowerCase(Locale.ROOT);
    if ((lower.equals("http") && port == 80) || (lower.equals("https") && port == 443)) {
      port = -1;
    }
    return lower + "://" + host.toLowerCase(Locale.ROOT) + (port < 0 ? "" : ":" + port);
  }

  private static String originOf(String url, String field) throws Refused {
    String found;
    try {
      found = originOrNull(new URI(url));
    } catch (URISyntaxException e) {
      found = null;
    }
    if (found == null) {
      throw new Refused(field + " " + url + " is not a URL");
    }
    return found;
  }

  private static String required(Map<String, @Nullable Object> body, String name) throws Refused {
    String value = text(body, name);
    if (value == null) {
      throw new Refused(name + " is required");
    }
    return value;
  }

  private static @Nullable String text(Map<String, @Nullable Object> body, String name)
      throws Refused {
    Object value = body.get(name);
    if (value == null || value instanceof String) {
      return (String) value;
    }
    throw new Refused(name + " must be a string");
  }

  private static boolean bool(Map<String, @Nullable Object> body, String name) throws Refused {
    if (body.get(name) instanceof Boolean value) {
      return value;
    }
    throw new Refused(name + " must be a boolean");
  }

  private static long number(Map<String, @Nullable Object> body, String name) throws Refused {
    if (body.get(name) instanceof Long value && value >= 0) {
      return value;
    }
    throw new Refused(name + " must be a non-negative integer");
  }

  private static @Nullable Map<String, @Nullable Object> object(
      Map<String, @Nullable Object> body, String name, Set<String> fields) throws Refused {
    Object value = body.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof Map<?, ?> map)) {
      throw new Refused(name + " must be an object");
    }
    Map<String, @Nullable Object> copy = new LinkedHashMap<>();
    for (Map.Entry<?, ?> entry : map.entrySet()) {
      String key = String.valueOf(entry.getKey());
      if (!fields.contains(key)) {
        throw new Refused("unknown field " + name + "." + key);
      }
      copy.put(key, entry.getValue());
    }
    return copy;
  }

  private static Map<String, @Nullable Object> error(String description) {
    Map<String, @Nullable Object> map = new LinkedHashMap<>();
    map.put("error", "invalid_request");
    map.put("error_description", description);
    return map;
  }

  private static void reply(HttpServletResponse response, int status, Map<String, ?> body)
      throws IOException {
    byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.setContentType("application/json");
    response.setContentLength(bytes.length);
    response.getOutputStream().write(bytes);
  }
}

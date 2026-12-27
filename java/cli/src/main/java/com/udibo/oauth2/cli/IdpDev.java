package com.udibo.oauth2.cli;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.cli.IdpConfig.DevClient;
import com.udibo.oauth2.cli.IdpConfig.DevUser;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * {@code udibo-oauth2 idp dev}: runs the development identity provider from a config file (or the
 * built-in demo config) and prints what it seeded.
 */
final class IdpDev {
  static final String SIGNING_KEY_VARIABLE = "IDP_SIGNING_KEY";
  static final String ADMIN_TOKEN_VARIABLE = "IDP_ADMIN_TOKEN";
  private static final List<String> VALUE_FLAGS =
      List.of("--config", "--port", "--hostname", "--issuer", "--admin-token");
  private static final List<String> BOOLEAN_FLAGS = List.of("--unsafe-remote-access");
  private static final Set<String> LOOPBACK_HOSTNAMES =
      Set.of("localhost", "127.0.0.1", "::1", "[::1]");
  private static final Set<String> WILDCARD_HOSTNAMES = Set.of("0.0.0.0", "::", "[::]");
  private static final Pattern IPV4 =
      Pattern.compile(
          "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");
  private static final String NOT_PRINTED = "(in the config file, not printed)";

  private IdpDev() {}

  /** The parsed options. */
  static final class Options {
    @Nullable String configPath;
    @Nullable Integer port;
    @Nullable String hostname;
    @Nullable String issuer;
    @Nullable String adminToken;
    boolean allowRemoteAccess;
  }

  /** A running provider. */
  static final class Running {
    private final HttpServer server;
    private final ExecutorService executor;
    private final CountDownLatch stopped = new CountDownLatch(1);
    final String url;
    final String issuer;
    final Secret adminToken;
    final String hostname;
    final int port;

    private Running(
        HttpServer server,
        ExecutorService executor,
        String url,
        String issuer,
        Secret adminToken,
        String hostname,
        int port) {
      this.server = server;
      this.executor = executor;
      this.url = url;
      this.issuer = issuer;
      this.adminToken = adminToken;
      this.hostname = hostname;
      this.port = port;
    }

    /** Stops the server; requests in flight get a moment to finish. Safe to call twice. */
    void stop() {
      if (stopped.getCount() == 0) {
        return;
      }
      server.stop(0);
      executor.shutdownNow();
      stopped.countDown();
    }

    /** Blocks until {@link #stop()}. */
    void awaitStop() throws InterruptedException {
      stopped.await();
    }
  }

  static String help() {
    return String.join(
        "\n",
        "Usage: udibo-oauth2 idp dev [--config <file>] [--port <number>]",
        "                            [--hostname <host>] [--issuer <url>]",
        "                            [--admin-token <token>] [--unsafe-remote-access]",
        "",
        "Runs a local OpenID provider for development and CI, with seeded users and",
        "clients and /__admin/ endpoints that mint tokens. State is in memory.",
        "",
        "Options:",
        "  --config <file>         Config file. Default: a built-in demo config.",
        "  --port <number>         Port to listen on. 0 picks a free port.",
        "  --hostname <host>       Address to bind. Default: loopback.",
        "  --issuer <url>          Issuer URL. Default: derived from the bind address.",
        "  --admin-token <token>   Token for /__admin/ requests, at least "
            + DevIdentityProvider.MIN_ADMIN_TOKEN_LENGTH,
        "                          characters. Default: " + ADMIN_TOKEN_VARIABLE + ", else a",
        "                          random one. Prefer the variable: other local users",
        "                          can read a command line.",
        "  --unsafe-remote-access  Allow binding an address that is not loopback.",
        "",
        SIGNING_KEY_VARIABLE + " holds the signing key; without it or a \"signingKey\"",
        "in the config, a key is generated for this process.");
  }

  static Options parse(List<String> args) throws CommandException {
    Options parsed = new Options();
    for (int index = 0; index < args.size(); index++) {
      String argument = args.get(index);
      int separator = argument.indexOf('=');
      String flag = separator == -1 ? argument : argument.substring(0, separator);
      if (BOOLEAN_FLAGS.contains(flag) && separator == -1) {
        parsed.allowRemoteAccess = true;
        continue;
      }
      if (!VALUE_FLAGS.contains(flag)) {
        List<String> expected = new ArrayList<>(VALUE_FLAGS);
        expected.addAll(BOOLEAN_FLAGS);
        throw new CommandException(
            "unknown option "
                + Arguments.shown(argument)
                + " (expected one of: "
                + String.join(", ", expected)
                + ")");
      }
      String value;
      if (separator == -1) {
        index++;
        value = index < args.size() ? args.get(index) : null;
      } else {
        value = argument.substring(separator + 1);
      }
      if (value == null || value.isEmpty()) {
        throw new CommandException(flag + " requires a value");
      }
      if (separator == -1 && value.startsWith("--")) {
        throw new CommandException(
            flag + " requires a value, got the option " + Arguments.shown(value));
      }
      switch (flag) {
        case "--config" -> parsed.configPath = value;
        case "--hostname" -> parsed.hostname = value;
        case "--issuer" -> parsed.issuer = value;
        case "--admin-token" -> parsed.adminToken = value;
        default -> parsed.port = port(value);
      }
    }
    return parsed;
  }

  private static int port(String value) throws CommandException {
    try {
      int port = Integer.parseInt(value);
      if (port >= 0 && port <= 65535) {
        return port;
      }
    } catch (NumberFormatException e) {
      // reported below
    }
    throw new CommandException("--port must be an integer between 0 and 65535");
  }

  /**
   * Whether a bind address only accepts connections from this machine. A non-loopback bind exposes
   * the admin endpoints to the network, so it needs an explicit opt-in.
   */
  static boolean isLoopbackHostname(String hostname) {
    return LOOPBACK_HOSTNAMES.contains(hostname)
        || (IPV4.matcher(hostname).matches() && hostname.startsWith("127."));
  }

  private static @Nullable String variable(Map<String, String> env, String name) {
    String value = env.get(name);
    return value == null || value.isEmpty() ? null : value;
  }

  private record Keys(List<SigningKey> keys, String source) {}

  private static List<SigningKey> importKeys(@Nullable Object value, String source)
      throws CommandException {
    List<?> jwks = value instanceof List<?> list ? list : java.util.Arrays.asList(value);
    List<SigningKey> keys = new ArrayList<>();
    for (Object jwk : jwks) {
      if (!(jwk instanceof Map<?, ?> map)) {
        throw new CommandException(source + " must hold a JWK object or an array of them");
      }
      try {
        @SuppressWarnings("unchecked")
        Map<String, @Nullable Object> typed = (Map<String, @Nullable Object>) map;
        keys.add(SigningKey.fromJwk(typed));
      } catch (RuntimeException e) {
        throw new CommandException(source + " holds an unusable key: " + e.getMessage());
      }
    }
    if (keys.isEmpty()) {
      throw new CommandException(source + " holds no keys");
    }
    return keys;
  }

  private static Keys signingKeys(IdpConfig config, Map<String, String> env)
      throws CommandException {
    String fromEnvironment = variable(env, SIGNING_KEY_VARIABLE);
    if (fromEnvironment != null) {
      Object jwk;
      try {
        jwk = Json.parse(fromEnvironment);
      } catch (RuntimeException e) {
        throw new CommandException(SIGNING_KEY_VARIABLE + " is not valid JSON");
      }
      return new Keys(importKeys(jwk, SIGNING_KEY_VARIABLE), SIGNING_KEY_VARIABLE);
    }
    if (config.signingKey != null) {
      return new Keys(importKeys(config.signingKey, "config.signingKey"), "the config file");
    }
    List<SigningAlgorithm> algorithms =
        config.signingAlgorithms == null
            ? List.of(SigningAlgorithm.ES256, SigningAlgorithm.RS256)
            : config.signingAlgorithms;
    List<SigningKey> keys = new ArrayList<>();
    for (SigningAlgorithm alg : algorithms) {
      try {
        keys.add(SigningKey.generate(alg));
      } catch (RuntimeException e) {
        throw new CommandException(
            "could not generate a " + alg + " key: " + e.getClass().getSimpleName());
      }
    }
    return new Keys(keys, "");
  }

  /** An address as Node prints it: IPv6 compressed, without a scope. */
  static String addressText(InetAddress address) {
    String text = address.getHostAddress();
    int scope = text.indexOf('%');
    if (scope != -1) {
      text = text.substring(0, scope);
    }
    if (!(address instanceof Inet6Address)) {
      return text;
    }
    String[] groups = text.split(":", -1);
    int bestStart = -1;
    int bestLength = 0;
    for (int i = 0; i < groups.length; ) {
      if (!groups[i].equals("0")) {
        i++;
        continue;
      }
      int start = i;
      while (i < groups.length && groups[i].equals("0")) {
        i++;
      }
      if (i - start > bestLength) {
        bestStart = start;
        bestLength = i - start;
      }
    }
    if (bestLength < 2) {
      return text;
    }
    String head = String.join(":", java.util.Arrays.copyOfRange(groups, 0, bestStart));
    String tail =
        String.join(
            ":", java.util.Arrays.copyOfRange(groups, bestStart + bestLength, groups.length));
    return head + "::" + tail;
  }

  private static String hostAuthority(String name, int port) {
    String bare =
        name.startsWith("[") && name.endsWith("]") ? name.substring(1, name.length() - 1) : name;
    return (bare.contains(":") ? "[" + bare + "]" : bare) + ":" + port;
  }

  /**
   * The {@code Host} values the server answers: its issuer, the address it bound and the name it
   * was asked to bind, plus the loopback names when bound to loopback. Anything else is a page that
   * resolved its own name to this machine (DNS rebinding).
   */
  static Set<String> servedHosts(String issuer, List<String> names, int port)
      throws CommandException {
    Set<String> hosts = new LinkedHashSet<>();
    for (String name : names) {
      hosts.add(hostAuthority(name, port).toLowerCase(Locale.ROOT));
    }
    URI uri;
    try {
      uri = new URI(issuer);
    } catch (java.net.URISyntaxException e) {
      throw new CommandException("the issuer " + Json.write(issuer) + " is not a URL");
    }
    String authority = uri.getRawAuthority();
    String host = uri.getHost();
    if (authority == null || host == null) {
      throw new CommandException("the issuer " + Json.write(issuer) + " is not a URL");
    }
    hosts.add(authority.toLowerCase(Locale.ROOT));
    if (uri.getPort() == -1) {
      hosts.add(
          hostAuthority(host, "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80)
              .toLowerCase(Locale.ROOT));
    }
    return hosts;
  }

  /**
   * Starts the provider and prints its banner.
   *
   * @throws CommandException when an option or the config is invalid, or the bind address is not
   *     loopback and {@code --unsafe-remote-access} was not passed
   */
  static Running start(
      List<String> args, PrintStream out, PrintStream err, Clock clock, Map<String, String> env)
      throws CommandException {
    Options options = parse(args);
    IdpConfig config =
        options.configPath != null ? IdpConfig.load(options.configPath) : IdpConfig.defaults();
    if (options.port != null) {
      config.port = options.port;
    }
    if (options.hostname != null) {
      config.hostname = options.hostname;
    }
    if (options.issuer != null) {
      config.issuer = options.issuer;
    }

    Keys keys = signingKeys(config, env);
    String fromVariable = variable(env, ADMIN_TOKEN_VARIABLE);
    String adminTokenSource =
        options.adminToken != null
            ? "--admin-token"
            : fromVariable != null ? ADMIN_TOKEN_VARIABLE : null;
    String chosenToken = options.adminToken != null ? options.adminToken : fromVariable;

    if (!isLoopbackHostname(config.hostname) && !options.allowRemoteAccess) {
      throw new CommandException(
          "refusing to bind "
              + config.hostname
              + ": a non-loopback address exposes the admin endpoints, which mint tokens for"
              + " any seeded user. Pass --unsafe-remote-access if the network really is one you"
              + " control.");
    }
    if (chosenToken != null && chosenToken.length() < DevIdentityProvider.MIN_ADMIN_TOKEN_LENGTH) {
      throw new CommandException(
          "the admin token must be at least "
              + DevIdentityProvider.MIN_ADMIN_TOKEN_LENGTH
              + " characters");
    }
    Secret adminToken = Secret.of(chosenToken != null ? chosenToken : Crypto.randomToken(16));
    StaticSigningKeyProvider signingKeys = new StaticSigningKeyProvider(keys.keys());
    DevIdentityProvider.assertClientsCanBeSigned(config, signingKeys);

    String bindName = config.hostname;
    if (bindName.startsWith("[") && bindName.endsWith("]")) {
      bindName = bindName.substring(1, bindName.length() - 1);
    }
    InetAddress requested;
    try {
      requested = InetAddress.getByName(bindName);
    } catch (UnknownHostException e) {
      throw new CommandException("cannot resolve the hostname " + Json.write(config.hostname));
    }
    HttpServer server;
    try {
      server = HttpServer.create(new InetSocketAddress(requested, config.port), 0);
    } catch (IOException e) {
      throw new CommandException(
          "cannot listen on "
              + hostAuthority(config.hostname, config.port)
              + ": "
              + e.getMessage());
    }
    InetSocketAddress bound = server.getAddress();
    // A dual-stack socket bound to 0.0.0.0 can report ::; name the address that was asked for.
    InetAddress address = bound.getAddress().isAnyLocalAddress() ? requested : bound.getAddress();
    String hostname = addressText(address);
    int port = bound.getPort();
    boolean quickSignIn = address.isLoopbackAddress();
    if (!quickSignIn && !options.allowRemoteAccess) {
      server.stop(0);
      throw new CommandException(
          "refusing to serve on "
              + hostname
              + ": "
              + config.hostname
              + " resolved to an address that is not loopback, which exposes the admin"
              + " endpoints. Pass --unsafe-remote-access if the network really is one you"
              + " control.");
    }
    String host = hostname.contains(":") ? "[" + hostname + "]" : hostname;
    String url = "http://" + host + ":" + port;
    String issuer =
        config.issuer != null
            ? config.issuer
            : "http://" + (WILDCARD_HOSTNAMES.contains(hostname) ? "localhost" : host) + ":" + port;
    Set<String> allowedHosts = null;
    try {
      if (quickSignIn) {
        allowedHosts =
            servedHosts(
                issuer, List.of(hostname, config.hostname, "localhost", "127.0.0.1", "::1"), port);
      } else if (!WILDCARD_HOSTNAMES.contains(hostname)) {
        allowedHosts = servedHosts(issuer, List.of(hostname, config.hostname), port);
      }
    } catch (CommandException e) {
      server.stop(0);
      throw e;
    }

    DevIdentityProvider idp;
    try {
      idp =
          new DevIdentityProvider(
              config, signingKeys, issuer, adminToken, clock, quickSignIn, allowedHosts);
    } catch (CommandException | RuntimeException e) {
      server.stop(0);
      throw e;
    }
    ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    server.setExecutor(executor);
    URI base = URI.create(url);
    server.createContext("/", exchange -> exchange(idp, base, exchange));
    server.start();
    Running running = new Running(server, executor, url, issuer, adminToken, hostname, port);

    out.println(banner(config, options, keys, running, quickSignIn, adminTokenSource));
    if (!quickSignIn) {
      err.println(
          "\nWARNING: bound to "
              + hostname
              + ", which is not loopback. Anyone who can reach this port can sign in with a"
              + " seeded user's password and use a client's secret (the demo config's are"
              + " public), and anyone who also holds the admin token can mint tokens for any"
              + " seeded user. One-click sign-in is off. Only do this on a network you control,"
              + " such as a CI job's private network.");
    }
    if (keys.source().isEmpty()) {
      err.println(
          "\nNo "
              + SIGNING_KEY_VARIABLE
              + " and no \"signingKey\" in the config: this key exists only for this process, so"
              + " tokens and JWKS change on every restart. Pin one with \"udibo-oauth2 oidc"
              + " keygen\".");
    }
    return running;
  }

  private static String banner(
      IdpConfig config,
      Options options,
      Keys keys,
      Running idp,
      boolean loopback,
      @Nullable String adminTokenSource) {
    List<String> lines = new ArrayList<>();
    lines.add("@udibo/oauth2 development identity provider");
    lines.add("");
    lines.add("  DEVELOPMENT AND CI ONLY. State is in memory and the /__admin/");
    lines.add("  endpoints mint tokens for any seeded user without their password.");
    lines.add("  Never expose this server to a network you do not control.");
    lines.add("");
    lines.add("Listening on " + idp.url);
    lines.add(
        "Reachable from: "
            + (loopback
                ? "this machine only (loopback)"
                : "ANY HOST THAT CAN REACH "
                    + idp.hostname
                    + ":"
                    + idp.port
                    + " — remote access was enabled explicitly"));
    lines.add(
        "Issuer: "
            + idp.issuer
            + (config.issuer != null
                ? ""
                : " (derived from the bind address; pin it with --issuer)"));
    lines.add("Discovery: " + idp.url + "/.well-known/openid-configuration");
    lines.add("JWKS: " + idp.url + "/jwks");
    List<SigningKey> list = keys.keys();
    String described;
    if (list.size() == 1) {
      described = "kid " + list.get(0).kid();
    } else {
      List<String> parts = new ArrayList<>();
      for (SigningKey key : list) {
        parts.add(key.alg() + " kid " + key.kid());
      }
      described = String.join(", ", parts);
    }
    lines.add(
        "ID token algorithms: "
            + String.join(", ", list.stream().map(key -> key.alg().toString()).toList())
            + " (default "
            + list.get(0).alg()
            + ", client option idTokenSignedResponseAlg)");
    lines.add(
        "Signing "
            + (list.size() == 1 ? "key" : "keys")
            + ": "
            + (keys.source().isEmpty() ? "generated" : "loaded from " + keys.source())
            + " ("
            + described
            + ")");
    lines.add(
        "Consent: " + (config.consent.equals("prompt") ? "prompted" : "granted automatically"));
    lines.add(
        "PKCE: "
            + (config.requirePkce
                ? "required"
                : "optional only for confidential OpenID Connect clients using a nonce"));
    lines.add("");
    if (adminTokenSource != null) {
      lines.add("Admin token: from " + adminTokenSource + " (not printed)");
    } else {
      lines.add("Admin token: " + idp.adminToken.expose());
    }
    lines.add(
        "  Send it as the "
            + DevIdentityProvider.ADMIN_TOKEN_HEADER
            + " header on every /__admin/ request.");
    if (adminTokenSource == null) {
      lines.add("  Set " + ADMIN_TOKEN_VARIABLE + " to choose it yourself.");
    }
    lines.add("");
    lines.addAll(describeSeed(config, options.configPath == null));
    return String.join("\n", lines);
  }

  static List<String> describeSeed(IdpConfig config, boolean printSecrets) {
    List<String> lines = new ArrayList<>();
    lines.add("Users:");
    if (config.users.isEmpty()) {
      lines.add("  (none)");
    }
    for (DevUser user : config.users) {
      lines.add(
          "  "
              + user.name()
              + "  password: "
              + (printSecrets ? user.password().expose() : NOT_PRINTED)
              + "  sub: "
              + user.id());
    }
    lines.add("");
    lines.add("Clients:");
    if (config.clients.isEmpty()) {
      lines.add("  (none)");
    }
    for (DevClient client : config.clients) {
      Secret secret = client.secret();
      lines.add(
          "  "
              + client.id()
              + "  "
              + (secret != null
                  ? "secret: " + (printSecrets ? secret.expose() : NOT_PRINTED)
                  : "public client"));
      lines.add("    grants: " + String.join(", ", client.grantNames()));
      lines.add(
          "    redirect URIs: "
              + (client.redirectUris().isEmpty()
                  ? "(none)"
                  : String.join(", ", client.redirectUris())));
      String audience = client.jwtAudience();
      lines.add(
          audience == null
              ? "    access tokens: opaque"
              : "    access tokens: jwt, audience " + audience);
    }
    return lines;
  }

  /** Serves one exchange through the provider. */
  private static void exchange(DevIdentityProvider idp, URI base, HttpExchange exchange)
      throws IOException {
    try (exchange) {
      HttpResponse response;
      String method = exchange.getRequestMethod();
      byte[] body;
      try (InputStream in = exchange.getRequestBody()) {
        body = in.readNBytes(AuthorizationServer.DEFAULT_MAX_BODY_BYTES + 1);
      }
      if (body.length > AuthorizationServer.DEFAULT_MAX_BODY_BYTES) {
        response =
            DevIdentityProvider.jsonError(
                413,
                "the request body is larger than "
                    + AuthorizationServer.DEFAULT_MAX_BODY_BYTES
                    + " bytes");
      } else {
        response = answer(idp, base, exchange, method, body);
      }
      HttpHeaders headers = response.headers();
      for (HttpHeaders.Field field : headers.fields()) {
        exchange.getResponseHeaders().add(field.name(), field.value());
      }
      byte[] out = response.body();
      boolean noBody =
          method.equals("HEAD")
              || response.status() == 204
              || response.status() == 304
              || out.length == 0;
      exchange.sendResponseHeaders(response.status(), noBody ? -1 : out.length);
      if (!noBody) {
        try (OutputStream stream = exchange.getResponseBody()) {
          stream.write(out);
        }
      }
    }
  }

  private static HttpResponse answer(
      DevIdentityProvider idp, URI base, HttpExchange exchange, String method, byte[] body) {
    URI target = exchange.getRequestURI();
    String rawPath = target.getRawPath();
    String rawQuery = target.getRawQuery();
    URI uri;
    try {
      uri =
          URI.create(
              base
                  + (rawPath == null || rawPath.isEmpty() ? "/" : rawPath)
                  + (rawQuery == null ? "" : "?" + rawQuery));
    } catch (IllegalArgumentException e) {
      return DevIdentityProvider.jsonError(400, "the request target is not a valid URL");
    }
    HttpRequest.Builder request = HttpRequest.builder(method, uri);
    for (Map.Entry<String, List<String>> header : exchange.getRequestHeaders().entrySet()) {
      for (String value : header.getValue()) {
        request.header(header.getKey().toLowerCase(Locale.ROOT), value);
      }
    }
    if (body.length > 0) {
      request.body(body);
    }
    try {
      return idp.handle(request.build());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return DevIdentityProvider.jsonError(503, "the server is shutting down");
    } catch (RuntimeException e) {
      return DevIdentityProvider.jsonError(500, "internal error: " + e.getClass().getSimpleName());
    }
  }

  /** Runs the provider until the process is stopped. */
  static void run(List<String> args, PrintStream out, PrintStream err, Clock clock)
      throws CommandException {
    Running running = start(args, out, err, clock, System.getenv());
    Runtime.getRuntime().addShutdownHook(new Thread(running::stop));
    try {
      running.awaitStop();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      running.stop();
    }
  }
}

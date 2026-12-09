package com.udibo.oauth2.cli;

import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.User;
import com.udibo.oauth2.internal.Json;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The development identity provider's configuration: the TypeScript provider's config file, parsed
 * with the same field names, defaults and messages. Unknown fields are refused, since a typo in a
 * dev config is otherwise a silent no-op.
 */
final class IdpConfig {
  static final int DEFAULT_PORT = 9000;
  static final String DEFAULT_HOSTNAME = "127.0.0.1";
  static final long DEFAULT_ACCESS_TOKEN_LIFETIME = 3600;
  static final List<String> DEFAULT_SCOPES =
      List.of("openid", "profile", "email", "offline_access");
  static final List<String> GRANT_NAMES =
      List.of("authorization_code", "client_credentials", "refresh_token", "password");
  static final List<String> DEFAULT_REDIRECT_URIS =
      List.of(
          "http://localhost:3000/callback",
          "http://localhost:5173/callback",
          "http://localhost:8000/callback");
  static final List<String> DEFAULT_CLIENT_GRANTS = List.of("authorization_code", "refresh_token");

  private static final List<String> CONFIG_FIELDS =
      List.of(
          "issuer",
          "hostname",
          "port",
          "consent",
          "requirePKCE",
          "scopesSupported",
          "accessTokenLifetime",
          "grants",
          "signingKey",
          "signingAlgorithms",
          "users",
          "clients",
          "corsOrigins");
  private static final List<String> USER_FIELDS = List.of("id", "username", "password", "claims");
  private static final List<String> CLIENT_FIELDS =
      List.of(
          "id",
          "secret",
          "redirectUris",
          "postLogoutRedirectUris",
          "grants",
          "ownerUserId",
          "accessTokenFormat",
          "audience",
          "idTokenSignedResponseAlg",
          "accessTokenSignedResponseAlg");

  /** A seeded user. {@code claims} never holds {@code sub}'s replacement: the id is the subject. */
  record DevUser(String id, String name, Secret password, Map<String, @Nullable Object> claims)
      implements User {
    @Override
    public Optional<String> username() {
      return Optional.of(name);
    }

    /** The user's claims, with {@code preferred_username} defaulting to the sign-in username. */
    Map<String, @Nullable Object> profile() {
      Map<String, @Nullable Object> profile = new LinkedHashMap<>();
      profile.put("preferred_username", name);
      profile.putAll(claims);
      return profile;
    }

    @Override
    public String toString() {
      return "DevUser[id=" + id + ", username=" + name + "]";
    }
  }

  /** A registered client. The secret stays out of {@link #toString()}. */
  record DevClient(
      String id,
      @Nullable Secret secret,
      List<String> redirectUris,
      @Nullable List<String> configuredPostLogoutRedirectUris,
      List<String> grantNames,
      @Nullable String ownerUserId,
      String format,
      @Nullable String audience,
      @Nullable SigningAlgorithm idTokenAlg,
      @Nullable SigningAlgorithm accessTokenAlg)
      implements Client {
    @Override
    public Set<GrantType> grants() {
      Set<GrantType> grants = new LinkedHashSet<>();
      for (String name : grantNames) {
        grants.add(GrantType.parse(name));
      }
      return grants;
    }

    /**
     * Every URI the end-session endpoint accepts as this client's {@code post_logout_redirect_uri}:
     * its {@code postLogoutRedirectUris}, then its {@code redirectUris}.
     */
    @Override
    public List<String> postLogoutRedirectUris() {
      Set<String> uris = new LinkedHashSet<>();
      if (configuredPostLogoutRedirectUris != null) {
        uris.addAll(configuredPostLogoutRedirectUris);
      }
      uris.addAll(redirectUris);
      return List.copyOf(uris);
    }

    @Override
    public AccessTokenFormat accessTokenFormat() {
      return format.equals("jwt") ? AccessTokenFormat.JWT : AccessTokenFormat.OPAQUE;
    }

    @Override
    public @Nullable SigningAlgorithm accessTokenSignedResponseAlg() {
      return accessTokenAlg;
    }

    @Override
    public @Nullable SigningAlgorithm idTokenSignedResponseAlg() {
      return idTokenAlg;
    }

    /** The audience of this client's JWT access tokens, or {@code null} for opaque ones. */
    @Nullable String jwtAudience() {
      if (!format.equals("jwt")) {
        return null;
      }
      return audience == null ? id : audience;
    }

    @Override
    public String toString() {
      return "DevClient[id=" + id + (secret == null ? ", public" : ", confidential") + "]";
    }
  }

  @Nullable String issuer;
  String hostname = DEFAULT_HOSTNAME;
  int port = DEFAULT_PORT;
  String consent = "auto";
  boolean requirePkce = true;
  List<String> scopesSupported = DEFAULT_SCOPES;
  long accessTokenLifetime = DEFAULT_ACCESS_TOKEN_LIFETIME;
  Map<String, Boolean> grants = defaultGrants();
  @Nullable Object signingKey;
  @Nullable List<SigningAlgorithm> signingAlgorithms;
  List<DevUser> users = List.of();
  List<DevClient> clients = List.of();
  List<String> corsOrigins = List.of();

  private static Map<String, Boolean> defaultGrants() {
    Map<String, Boolean> grants = new LinkedHashMap<>();
    grants.put("authorization_code", true);
    grants.put("client_credentials", true);
    grants.put("refresh_token", true);
    grants.put("password", false);
    return grants;
  }

  /**
   * The configuration used without {@code --config}: one confidential client, one public client,
   * and one user, all on well-known localhost ports.
   */
  static IdpConfig defaults() {
    IdpConfig config = new IdpConfig();
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    claims.put("name", "Alice Example");
    claims.put("email", "alice@example.com");
    claims.put("email_verified", true);
    config.users =
        List.of(
            new DevUser(
                "user-alice",
                "alice@example.com",
                Secret.of("password"),
                Collections.unmodifiableMap(claims)));
    config.clients =
        List.of(
            new DevClient(
                "dev-client",
                Secret.of("dev-secret"),
                DEFAULT_REDIRECT_URIS,
                null,
                List.of("authorization_code", "refresh_token", "client_credentials"),
                "user-alice",
                "opaque",
                null,
                null,
                null),
            new DevClient(
                "dev-public-client",
                null,
                DEFAULT_REDIRECT_URIS,
                null,
                DEFAULT_CLIENT_GRANTS,
                null,
                "opaque",
                null,
                null,
                null));
    return config;
  }

  /**
   * Reads and validates a config file. Every message names the file.
   *
   * @throws CommandException when the file is unreadable, is not JSON, or fails {@link #parse}
   */
  static IdpConfig load(String path) throws CommandException {
    byte[] bytes;
    try {
      bytes = Files.readAllBytes(Path.of(path));
    } catch (IOException | RuntimeException e) {
      throw new CommandException("cannot read config " + path + ": " + Rotate.reason(e));
    }
    Object value;
    try {
      value = Json.parse(bytes);
    } catch (Json.JsonException e) {
      throw new CommandException(path + " is not valid JSON: " + e.getMessage());
    }
    try {
      return parse(value);
    } catch (CommandException e) {
      throw new CommandException(path + ": " + e.getMessage());
    }
  }

  private static CommandException fail(String path, String expectation) {
    return new CommandException(path + " " + expectation);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, @Nullable Object> record(@Nullable Object value, String path)
      throws CommandException {
    if (!(value instanceof Map<?, ?> map)) {
      throw fail(path, "must be an object");
    }
    return (Map<String, @Nullable Object>) map;
  }

  private static void rejectUnknown(
      Map<String, @Nullable Object> value, String path, List<String> allowed)
      throws CommandException {
    for (String key : value.keySet()) {
      if (!allowed.contains(key)) {
        throw fail(
            path + "." + key,
            "is not a known option (expected one of: " + String.join(", ", allowed) + ")");
      }
    }
  }

  private static String string(@Nullable Object value, String path) throws CommandException {
    if (!(value instanceof String s) || s.isEmpty()) {
      throw fail(path, "must be a non-empty string");
    }
    return s;
  }

  private static @Nullable String optionalString(
      Map<String, @Nullable Object> source, String key, String path) throws CommandException {
    return source.containsKey(key) ? string(source.get(key), path) : null;
  }

  private static List<String> stringArray(@Nullable Object value, String path)
      throws CommandException {
    if (!(value instanceof List<?> list)) {
      throw fail(path, "must be an array of strings");
    }
    List<String> strings = new ArrayList<>();
    for (int i = 0; i < list.size(); i++) {
      strings.add(string(list.get(i), path + "[" + i + "]"));
    }
    return List.copyOf(strings);
  }

  private static long integer(@Nullable Object value, String path, long min, long max)
      throws CommandException {
    if (!(value instanceof Number number)
        || !(number instanceof Long || number instanceof Integer)
        || number.longValue() < min
        || number.longValue() > max) {
      throw fail(path, "must be an integer >= " + min);
    }
    return number.longValue();
  }

  private static boolean bool(@Nullable Object value, String path) throws CommandException {
    if (!(value instanceof Boolean b)) {
      throw fail(path, "must be true or false");
    }
    return b;
  }

  private static List<?> array(@Nullable Object value, String path) throws CommandException {
    if (!(value instanceof List<?> list)) {
      throw fail(path, "must be an array");
    }
    return list;
  }

  private static Map<String, Boolean> parseGrants(@Nullable Object value, String path)
      throws CommandException {
    Map<String, @Nullable Object> source = record(value, path);
    rejectUnknown(source, path, GRANT_NAMES);
    Map<String, Boolean> grants = defaultGrants();
    for (String key : GRANT_NAMES) {
      if (source.containsKey(key)) {
        grants.put(key, bool(source.get(key), path + "." + key));
      }
    }
    return grants;
  }

  private static DevUser parseUser(@Nullable Object value, String path) throws CommandException {
    Map<String, @Nullable Object> source = record(value, path);
    rejectUnknown(source, path, USER_FIELDS);
    String username = string(source.get("username"), path + ".username");
    String id = optionalString(source, "id", path + ".id");
    String password = string(source.get("password"), path + ".password");
    Map<String, @Nullable Object> claims =
        source.containsKey("claims")
            ? Collections.unmodifiableMap(
                new LinkedHashMap<>(record(source.get("claims"), path + ".claims")))
            : Map.of();
    return new DevUser(id == null ? username : id, username, Secret.of(password), claims);
  }

  private static DevClient parseClient(@Nullable Object value, String path)
      throws CommandException {
    Map<String, @Nullable Object> source = record(value, path);
    rejectUnknown(source, path, CLIENT_FIELDS);
    List<String> grants =
        source.containsKey("grants")
            ? stringArray(source.get("grants"), path + ".grants")
            : DEFAULT_CLIENT_GRANTS;
    List<String> redirectUris =
        source.containsKey("redirectUris")
            ? stringArray(source.get("redirectUris"), path + ".redirectUris")
            : List.of();
    if (grants.contains("authorization_code") && redirectUris.isEmpty()) {
      throw fail(
          path + ".redirectUris",
          "must list at least one URI for a client using the authorization_code grant");
    }
    String id = string(source.get("id"), path + ".id");
    String format = "opaque";
    if (source.containsKey("accessTokenFormat")) {
      Object raw = source.get("accessTokenFormat");
      if ("jwt".equals(raw)) {
        format = "jwt";
      } else if (!"opaque".equals(raw)) {
        throw fail(path + ".accessTokenFormat", "must be \"opaque\" or \"jwt\"");
      }
    }
    String audience = optionalString(source, "audience", path + ".audience");
    if (audience != null && !format.equals("jwt")) {
      throw fail(
          path + ".audience",
          "only applies with \"accessTokenFormat\": \"jwt\" (opaque tokens carry no audience)");
    }
    if (source.containsKey("accessTokenSignedResponseAlg") && !format.equals("jwt")) {
      throw fail(
          path + ".accessTokenSignedResponseAlg",
          "only applies with \"accessTokenFormat\": \"jwt\" (opaque tokens are not signed)");
    }
    return new DevClient(
        id,
        Secret.ofNullable(optionalString(source, "secret", path + ".secret")),
        redirectUris,
        source.containsKey("postLogoutRedirectUris")
            ? stringArray(source.get("postLogoutRedirectUris"), path + ".postLogoutRedirectUris")
            : null,
        grants,
        optionalString(source, "ownerUserId", path + ".ownerUserId"),
        format,
        audience,
        source.containsKey("idTokenSignedResponseAlg")
            ? algorithm(source.get("idTokenSignedResponseAlg"), path + ".idTokenSignedResponseAlg")
            : null,
        source.containsKey("accessTokenSignedResponseAlg")
            ? algorithm(
                source.get("accessTokenSignedResponseAlg"), path + ".accessTokenSignedResponseAlg")
            : null);
  }

  private static SigningAlgorithm algorithm(@Nullable Object value, String path)
      throws CommandException {
    if (value instanceof String name) {
      Optional<SigningAlgorithm> alg = SigningAlgorithm.fromValue(name);
      if (alg.isPresent()) {
        return alg.get();
      }
    }
    throw fail(path, "must be one of " + Arguments.algorithmNames(", "));
  }

  private static List<SigningAlgorithm> algorithms(@Nullable Object value, String path)
      throws CommandException {
    if (!(value instanceof List<?> list) || list.isEmpty()) {
      throw fail(path, "must be a non-empty array");
    }
    List<SigningAlgorithm> algorithms = new ArrayList<>();
    for (int i = 0; i < list.size(); i++) {
      algorithms.add(algorithm(list.get(i), path + "[" + i + "]"));
    }
    if (new HashSet<>(algorithms).size() != algorithms.size()) {
      throw fail(path, "must not repeat an algorithm");
    }
    return List.copyOf(algorithms);
  }

  private static Object signingKey(@Nullable Object value, String path) throws CommandException {
    if (!(value instanceof List<?> list)) {
      return signingJwk(value, path);
    }
    if (list.isEmpty()) {
      throw fail(path, "must list at least one key");
    }
    List<Object> keys = new ArrayList<>();
    for (int i = 0; i < list.size(); i++) {
      keys.add(signingJwk(list.get(i), path + "[" + i + "]"));
    }
    return keys;
  }

  private static Map<String, @Nullable Object> signingJwk(@Nullable Object value, String path)
      throws CommandException {
    Map<String, @Nullable Object> jwk = record(value, path);
    string(jwk.get("kty"), path + ".kty");
    if (!(jwk.get("d") instanceof String) && !(jwk.get("priv") instanceof String)) {
      string(jwk.get("d"), path + ".d");
    }
    return jwk;
  }

  /** The origin of an {@code http(s)} URI, or {@code null}. */
  static @Nullable String webOrigin(String uri) {
    URI parsed;
    try {
      parsed = new URI(uri);
    } catch (URISyntaxException e) {
      return null;
    }
    String scheme = parsed.getScheme();
    if (scheme == null || parsed.getHost() == null || parsed.getRawUserInfo() != null) {
      return null;
    }
    scheme = scheme.toLowerCase(Locale.ROOT);
    if (!scheme.equals("http") && !scheme.equals("https")) {
      return null;
    }
    int port = parsed.getPort();
    boolean defaultPort =
        port == -1
            || (scheme.equals("http") && port == 80)
            || (scheme.equals("https") && port == 443);
    return scheme
        + "://"
        + parsed.getHost().toLowerCase(Locale.ROOT)
        + (defaultPort ? "" : ":" + port);
  }

  private static boolean exactWebOrigin(String entry) {
    return !entry.contains("*") && entry.equals(webOrigin(entry));
  }

  /**
   * The browser origins the provider answers CORS for: the {@code http(s)} origin of every client
   * redirect URI and post-logout redirect URI, plus each {@code corsOrigins} entry.
   */
  Set<String> corsOriginSet() {
    Set<String> origins = new LinkedHashSet<>();
    for (DevClient client : clients) {
      for (String uri : client.postLogoutRedirectUris()) {
        String origin = webOrigin(uri);
        if (origin != null) {
          origins.add(origin);
        }
      }
    }
    for (String entry : corsOrigins) {
      if (exactWebOrigin(entry)) {
        origins.add(entry);
      }
    }
    return origins;
  }

  /**
   * Validates parsed JSON and fills in defaults.
   *
   * @throws CommandException when a field is missing, mistyped, or unrecognized; the message names
   *     the offending path
   */
  static IdpConfig parse(@Nullable Object value) throws CommandException {
    Map<String, @Nullable Object> source = record(value, "config");
    rejectUnknown(source, "config", CONFIG_FIELDS);
    IdpConfig config = defaults();
    if (source.containsKey("users")) {
      List<?> entries = array(source.get("users"), "config.users");
      List<DevUser> users = new ArrayList<>();
      for (int i = 0; i < entries.size(); i++) {
        users.add(parseUser(entries.get(i), "users[" + i + "]"));
      }
      config.users = List.copyOf(users);
    }
    if (source.containsKey("clients")) {
      List<?> entries = array(source.get("clients"), "config.clients");
      List<DevClient> clients = new ArrayList<>();
      for (int i = 0; i < entries.size(); i++) {
        clients.add(parseClient(entries.get(i), "clients[" + i + "]"));
      }
      config.clients = List.copyOf(clients);
    }
    Set<String> userIds = new HashSet<>();
    for (DevUser user : config.users) {
      if (!userIds.add(user.id())) {
        throw fail("users", "contains more than one user with id \"" + user.id() + "\"");
      }
    }
    if (source.containsKey("signingKey") && source.containsKey("signingAlgorithms")) {
      throw fail(
          "config.signingAlgorithms",
          "cannot be combined with \"signingKey\": pinned keys choose the algorithms");
    }
    Set<String> clientIds = new HashSet<>();
    for (DevClient client : config.clients) {
      if (!clientIds.add(client.id())) {
        throw fail("clients", "contains more than one client with id \"" + client.id() + "\"");
      }
    }
    config.issuer = optionalString(source, "issuer", "config.issuer");
    if (source.containsKey("hostname")) {
      config.hostname = string(source.get("hostname"), "config.hostname");
    }
    if (source.containsKey("port")) {
      config.port = (int) integer(source.get("port"), "config.port", 0, 65535);
    }
    if (source.containsKey("consent")) {
      String consent = string(source.get("consent"), "config.consent");
      if (!consent.equals("auto") && !consent.equals("prompt")) {
        throw fail("config.consent", "must be \"auto\" or \"prompt\"");
      }
      config.consent = consent;
    }
    if (source.containsKey("requirePKCE")) {
      config.requirePkce = bool(source.get("requirePKCE"), "config.requirePKCE");
    }
    if (source.containsKey("scopesSupported")) {
      config.scopesSupported = stringArray(source.get("scopesSupported"), "config.scopesSupported");
    }
    if (source.containsKey("accessTokenLifetime")) {
      config.accessTokenLifetime =
          integer(
              source.get("accessTokenLifetime"),
              "config.accessTokenLifetime",
              1,
              Long.MAX_VALUE / 1000);
    }
    if (source.containsKey("grants")) {
      config.grants = parseGrants(source.get("grants"), "config.grants");
    }
    if (source.containsKey("signingKey")) {
      config.signingKey = signingKey(source.get("signingKey"), "config.signingKey");
    }
    if (source.containsKey("signingAlgorithms")) {
      config.signingAlgorithms =
          algorithms(source.get("signingAlgorithms"), "config.signingAlgorithms");
    }
    if (source.containsKey("corsOrigins")) {
      List<String> origins = stringArray(source.get("corsOrigins"), "config.corsOrigins");
      for (int i = 0; i < origins.size(); i++) {
        if (!exactWebOrigin(origins.get(i))) {
          throw fail(
              "config.corsOrigins[" + i + "]",
              "must be an http(s) origin with no path or wildcard, such as"
                  + " \"http://localhost:3000\"");
        }
      }
      config.corsOrigins = origins;
    }
    return config;
  }

  @Override
  public String toString() {
    return "IdpConfig[hostname="
        + hostname
        + ", port="
        + port
        + ", users="
        + users.size()
        + ", clients="
        + clients.size()
        + "]";
  }
}

package com.udibo.oauth2.cli;

import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * The {@code oidc rotate} command: replaces one algorithm's current signing key with a new one and
 * moves the old key to {@code previous}, so it stays published while the tokens it signed expire.
 */
final class Rotate {
  private static final long REMOVAL_MARGIN_SECONDS = 300;
  private static final long MAX_TOKEN_LIFETIME_SECONDS = 315_360_000;
  private static final DateTimeFormatter ISO =
      DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  private Rotate() {}

  private record Options(
      String keys,
      @Nullable String out,
      boolean stdout,
      @Nullable SigningAlgorithm alg,
      long tokenLifetimeSeconds) {}

  private record KeySet(List<Map<String, @Nullable Object>> current, List<Object> previous) {}

  static String help() {
    return String.join(
        "\n",
        "Usage: udibo-oauth2 oidc rotate --keys <file> (--out <file> | --stdout)",
        "                           --token-lifetime <seconds> [--alg <alg>]",
        "",
        "Replaces one algorithm's current signing key with a new one and moves the",
        "old key to previous, so it stays published while the tokens it signed",
        "expire. Prints when the old key can be removed.",
        "",
        "Options:",
        "  --keys <file>               Key set file: one private JWK, a list of current",
        "                              keys (default first), or { current, previous }.",
        "  --out <file>                Write the new set here, atomically, private to",
        "                              this user (mode 600 on Unix). May be --keys.",
        "  --stdout                    Print the new set, private keys included.",
        "  --token-lifetime <seconds>  Longest lifetime of a token the old key signed.",
        "  --alg <" + Arguments.algorithmNames("|") + ">",
        "                              The key to rotate. Default: the default key's.");
  }

  private static Options parse(List<String> args) throws CommandException {
    Map<String, String> values = new HashMap<>();
    boolean stdout = false;
    for (int index = 0; index < args.size(); index++) {
      String arg = args.get(index);
      if (arg.equals("--stdout")) {
        stdout = true;
        continue;
      }
      int equals = arg.indexOf('=');
      String flag = equals < 0 ? arg : arg.substring(0, equals);
      String inline = equals < 0 ? null : arg.substring(equals + 1);
      if (!List.of("--keys", "--out", "--alg", "--token-lifetime").contains(flag)) {
        throw new CommandException("oidc rotate does not take " + Arguments.shown(arg));
      }
      String value = inline;
      if (value == null) {
        index++;
        value = index < args.size() ? args.get(index) : null;
        if (value != null && value.startsWith("--")) {
          value = null;
        }
      }
      if (value == null) {
        throw new CommandException(flag + " needs a value");
      }
      values.put(flag, value);
    }
    String keys = values.get("--keys");
    if (keys == null) {
      throw new CommandException("oidc rotate needs --keys <file>");
    }
    if (Arguments.looksLikeJson(keys)) {
      throw new CommandException("--keys takes the path of a key set file, not the key itself");
    }
    String lifetime = values.get("--token-lifetime");
    if (lifetime == null) {
      throw new CommandException("oidc rotate needs --token-lifetime <seconds>");
    }
    long seconds = lifetime.matches("[1-9][0-9]{0,9}") ? Long.parseLong(lifetime) : -1;
    if (seconds < 1 || seconds > MAX_TOKEN_LIFETIME_SECONDS) {
      throw new CommandException(
          "--token-lifetime must be a positive whole number of seconds up to "
              + MAX_TOKEN_LIFETIME_SECONDS
              + " (10 years), got: "
              + Arguments.shown(lifetime));
    }
    String out = values.get("--out");
    if (out == null && !stdout) {
      throw new CommandException(
          "oidc rotate writes private keys: pass --out <file>, or --stdout to print them");
    }
    String algName = values.get("--alg");
    SigningAlgorithm alg = null;
    if (algName != null) {
      alg =
          SigningAlgorithm.fromValue(algName)
              .orElseThrow(() ->
                  new CommandException(
                      "oidc rotate --alg must be one of "
                          + Arguments.algorithmNames(", ")
                          + ", got: "
                          + Arguments.shown(algName)));
    }
    return new Options(keys, out, stdout, alg, seconds);
  }

  private static KeySet read(String path) throws CommandException {
    Object value;
    try {
      value = Json.parse(Files.readAllBytes(Path.of(path)));
    } catch (Json.JsonException e) {
      throw new CommandException(path + " is not JSON");
    } catch (IOException | RuntimeException e) {
      throw new CommandException("could not read the --keys file (" + reason(e) + ")");
    }
    KeySet set = toKeySet(value, path);
    if (set.current().isEmpty()) {
      throw new CommandException(path + " must list at least one current key");
    }
    for (int index = 0; index < set.current().size(); index++) {
      Map<String, @Nullable Object> jwk = set.current().get(index);
      if (!(jwk.get("d") instanceof String) && !(jwk.get("priv") instanceof String)) {
        throw new CommandException(
            path + " must hold private signing keys: current[" + index + "] has no private key");
      }
    }
    return set;
  }

  private static KeySet toKeySet(@Nullable Object value, String path) throws CommandException {
    if (value instanceof List<?> list) {
      return new KeySet(jwks(list, path), List.of());
    }
    if (!(value instanceof Map<?, ?> map)) {
      throw new CommandException(
          path + " must hold a JWK, a list of JWKs, or { current, previous }");
    }
    if (!map.containsKey("current")) {
      return new KeySet(List.of(jwk(map, path)), List.of());
    }
    Object current = map.get("current");
    List<?> currentList = current instanceof List<?> list ? list : java.util.Arrays.asList(current);
    Object previous = map.containsKey("previous") ? map.get("previous") : List.of();
    if (!(previous instanceof List<?> previousList)) {
      throw new CommandException(path + " previous must be a list of JWKs");
    }
    return new KeySet(jwks(currentList, path), new ArrayList<>(jwks(previousList, path)));
  }

  private static List<Map<String, @Nullable Object>> jwks(List<?> values, String path)
      throws CommandException {
    List<Map<String, @Nullable Object>> jwks = new ArrayList<>();
    for (Object value : values) {
      jwks.add(jwk(value, path));
    }
    return jwks;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, @Nullable Object> jwk(@Nullable Object value, String path)
      throws CommandException {
    if (!(value instanceof Map<?, ?> map)) {
      throw new CommandException(path + " must hold JWK objects");
    }
    return (Map<String, @Nullable Object>) map;
  }

  private static @Nullable String algorithmOf(Map<String, @Nullable Object> jwk) {
    if (jwk.get("alg") instanceof String alg) {
      return alg;
    }
    if ("RSA".equals(jwk.get("kty"))) {
      return "RS256";
    }
    if ("EC".equals(jwk.get("kty")) && "P-256".equals(jwk.get("crv"))) {
      return "ES256";
    }
    return null;
  }

  static void run(List<String> args, PrintStream out, PrintStream err, Clock clock)
      throws CommandException {
    Options options = parse(args);
    KeySet set = read(options.keys());
    List<String> algorithms = new ArrayList<>();
    for (int index = 0; index < set.current().size(); index++) {
      String alg = algorithmOf(set.current().get(index));
      if (alg == null) {
        throw new CommandException(
            options.keys() + " current[" + index + "] has no alg; add the key's \"alg\"");
      }
      algorithms.add(alg);
    }
    String algName = options.alg() == null ? algorithms.get(0) : options.alg().value();
    int index = algorithms.indexOf(algName);
    if (index < 0) {
      throw new CommandException("the key set has no current " + algName + " key to rotate");
    }
    SigningAlgorithm alg =
        SigningAlgorithm.fromValue(algName)
            .orElseThrow(() ->
                new CommandException(
                    "the default key's alg is not one of " + Arguments.algorithmNames(", ")));
    Map<String, @Nullable Object> old = set.current().get(index);
    String oldKid;
    try {
      oldKid = old.get("kid") instanceof String kid ? kid : Jwk.thumbprint(old);
    } catch (IllegalArgumentException e) {
      throw new CommandException("the key to rotate is not a valid " + algName + " JWK");
    }
    SigningKey replacementKey;
    try {
      replacementKey = SigningKey.generate(alg);
    } catch (IllegalArgumentException e) {
      throw new CommandException(String.valueOf(e.getMessage()));
    }
    Map<String, @Nullable Object> replacement =
        Json.parseObject(replacementKey.exportJwk().expose().getBytes(StandardCharsets.UTF_8));
    List<Object> current = new ArrayList<>(set.current());
    current.set(index, replacement);
    List<Object> previous = new ArrayList<>();
    previous.add(old);
    previous.addAll(set.previous());
    Map<String, Object> rotated = new java.util.LinkedHashMap<>();
    rotated.put("current", current);
    rotated.put("previous", previous);
    String contents = PrettyJson.write(rotated) + "\n";
    if (options.stdout()) {
      out.print(contents);
      out.flush();
    }
    String reset = options.out() == null ? null : writePrivately(options.out(), contents);
    Instant removeAfter =
        clock
            .instant()
            .plusSeconds(options.tokenLifetimeSeconds() + REMOVAL_MARGIN_SECONDS)
            .truncatedTo(ChronoUnit.MILLIS);
    err.println(
        String.join(
            "\n",
            "Rotated the "
                + algName
                + " signing key: kid "
                + replacementKey.kid()
                + " now signs, kid "
                + oldKid
                + " is previous.",
            "",
            "Deploy the new key set to every instance. Keep the previous key published",
            "until every token it signed has expired: the token lifetime ("
                + options.tokenLifetimeSeconds()
                + " s)",
            "plus "
                + REMOVAL_MARGIN_SECONDS / 60
                + " minutes for clock skew, counted from when the last instance",
            "stops signing with it.",
            "Remove kid " + oldKid + " from previous no earlier than " + ISO.format(removeAfter),
            "if you deploy now."));
    if (reset != null) {
      err.println(
          "\nThe rewritten key file is private to this user (mode 600); it had "
              + reset
              + ". Restore what the service that reads it needs.");
    }
  }

  private static @Nullable String writePrivately(String out, String contents)
      throws CommandException {
    Path path = Path.of(out);
    Map<String, Object> before = null;
    if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
      BasicFileAttributes attributes;
      try {
        attributes =
            Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      } catch (IOException e) {
        throw new CommandException("could not write the --out file (" + reason(e) + ")");
      }
      if (attributes.isSymbolicLink()) {
        throw new CommandException("--out is a symlink; pass the path of the file itself");
      }
      if (!attributes.isRegularFile()) {
        throw new CommandException("--out must be a regular file or a new path");
      }
      before = unixAttributes(path);
    }
    Path temporary = Path.of(out + "." + UUID.randomUUID() + ".tmp");
    boolean posix = path.getFileSystem().supportedFileAttributeViews().contains("posix");
    FileAttribute<?>[] attributes =
        posix
            ? new FileAttribute<?>[] {
              PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            }
            : new FileAttribute<?>[0];
    try {
      Files.createFile(temporary, attributes);
    } catch (IOException e) {
      throw new CommandException("could not write the --out file (" + reason(e) + ")");
    }
    try {
      Files.writeString(
          temporary,
          contents,
          StandardCharsets.UTF_8,
          StandardOpenOption.WRITE,
          StandardOpenOption.TRUNCATE_EXISTING,
          StandardOpenOption.SYNC);
      Files.move(
          temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    } catch (IOException e) {
      try {
        Files.deleteIfExists(temporary);
      } catch (IOException ignored) {
        // The write already failed; that failure is the one to report.
      }
      throw new CommandException("could not write the --out file (" + reason(e) + ")");
    }
    if (before == null) {
      return null;
    }
    Map<String, Object> after = unixAttributes(path);
    return after == null ? null : resetPermissions(before, after);
  }

  private static @Nullable Map<String, Object> unixAttributes(Path path) {
    try {
      return Files.readAttributes(path, "unix:uid,gid,mode", LinkOption.NOFOLLOW_LINKS);
    } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
      return null;
    }
  }

  static @Nullable String resetPermissions(Map<String, Object> before, Map<String, Object> after) {
    List<String> changed = new ArrayList<>();
    if (!java.util.Objects.equals(before.get("uid"), after.get("uid"))) {
      changed.add("owner " + before.get("uid"));
    }
    if (!java.util.Objects.equals(before.get("gid"), after.get("gid"))) {
      changed.add("group " + before.get("gid"));
    }
    int modeBefore = before.get("mode") instanceof Integer mode ? mode & 07777 : 0;
    int modeAfter = after.get("mode") instanceof Integer mode ? mode & 07777 : 0;
    if (modeBefore != modeAfter) {
      changed.add("mode " + Integer.toOctalString(modeBefore));
    }
    return changed.isEmpty() ? null : String.join(", ", changed);
  }

  /** A short, input-free reason for a file failure, like the errno code the other ports print. */
  static String reason(Exception e) {
    if (e instanceof NoSuchFileException) {
      return "ENOENT";
    }
    if (e instanceof AccessDeniedException) {
      return "EACCES";
    }
    if (e instanceof FileAlreadyExistsException) {
      return "EEXIST";
    }
    return e.getClass().getSimpleName();
  }
}

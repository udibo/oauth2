package com.udibo.oauth2.cli;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;

/**
 * The {@code udibo-oauth2} executable: the one-off operator commands a deployment needs, so
 * generating key material never means pasting a scratch script into a terminal.
 *
 * <pre>{@code
 * udibo-oauth2 oidc keygen
 * udibo-oauth2 oidc rotate --keys keys.json --out keys.json --token-lifetime 3600
 * udibo-oauth2 idp dev --port 9400
 * }</pre>
 *
 * <p>Only {@code oidc rotate --out} writes to disk.
 */
public final class Cli {
  private interface Command {
    void run(List<String> args, PrintStream out, PrintStream err, Clock clock)
        throws CommandException;
  }

  private record Entry(String summary, String help, Command command) {}

  private static final Map<String, Entry> COMMANDS = commands();

  private Cli() {}

  private static Map<String, Entry> commands() {
    Map<String, Entry> commands = new LinkedHashMap<>();
    commands.put(
        "oidc keygen",
        new Entry(
            "Generate an OIDC signing key for OIDC_SIGNING_KEY (--alg, ES256 by default).",
            Keygen.help(),
            (args, out, err, clock) -> Keygen.run(args, out, err)));
    commands.put(
        "oidc rotate",
        new Entry(
            "Replace one algorithm's signing key in a key set file, keeping the old one as"
                + " previous.",
            Rotate.help(),
            Rotate::run));
    commands.put(
        "idp dev",
        new Entry(
            "Run a local identity provider for development and CI.", IdpDev.help(), IdpDev::run));
    return commands;
  }

  /**
   * The executable's entry point: runs {@link #run(List, PrintStream, PrintStream)} on the
   * process's arguments and exits with its code.
   *
   * @param args the command-line arguments
   */
  public static void main(String[] args) {
    PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
    PrintStream err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
    System.exit(run(List.of(args), out, err));
  }

  /**
   * Runs one CLI invocation and answers the exit code the process should use: {@code 0} when the
   * command succeeded or help was requested, {@code 1} for no command, an unknown command, a bad
   * argument, or a command failure.
   *
   * <p>Help text and the version use {@code out}. {@code <command> --help} prints that command's
   * options. Missing or unknown commands and command failures report on {@code err}. A successful
   * {@code oidc keygen} writes one JWK line on {@code out} and guidance on {@code err}: check the
   * exit code before storing {@code out} as a secret.
   *
   * @param args the arguments after the executable's name
   * @param out where results and help go
   * @param err where guidance and errors go
   * @return the exit code
   */
  public static int run(List<String> args, PrintStream out, PrintStream err) {
    return run(args, out, err, Clock.systemUTC());
  }

  static int run(List<String> args, PrintStream out, PrintStream err, Clock clock) {
    if (args.isEmpty()) {
      err.println(usage());
      return 1;
    }
    if (args.contains("--help") || args.contains("-h")) {
      Match match = match(args);
      out.println(match == null ? usage() : match.entry().help());
      return 0;
    }
    if (args.size() == 1 && (args.get(0).equals("--version") || args.get(0).equals("-V"))) {
      out.println("udibo-oauth2 " + version());
      return 0;
    }
    Match match = match(args);
    if (match == null) {
      err.println(
          "error: unknown command \""
              + args.stream().map(Arguments::shown).collect(Collectors.joining(" "))
              + "\"\n\n"
              + usage());
      return 1;
    }
    try {
      match.entry().command().run(match.args(), out, err, clock);
      return 0;
    } catch (CommandException e) {
      err.println("error: " + e.getMessage());
      return 1;
    }
  }

  private record Match(Entry entry, List<String> args) {}

  private static @Nullable Match match(List<String> args) {
    for (int depth = 2; depth >= 1; depth--) {
      if (args.size() < depth) {
        continue;
      }
      Entry entry = COMMANDS.get(String.join(" ", args.subList(0, depth)));
      if (entry != null) {
        return new Match(entry, new ArrayList<>(args.subList(depth, args.size())));
      }
    }
    return null;
  }

  static String version() {
    Properties properties = new Properties();
    try (InputStream in = Cli.class.getResourceAsStream("version.properties")) {
      if (in != null) {
        properties.load(in);
      }
    } catch (IOException e) {
      // No version resource: report a development build.
    }
    return properties.getProperty("version", "(development build)");
  }

  static String usage() {
    int width = "-V, --version".length();
    for (String name : COMMANDS.keySet()) {
      width = Math.max(width, name.length());
    }
    String format = "  %-" + width + "s  %s";
    List<String> lines = new ArrayList<>();
    lines.add("udibo-oauth2: operator commands for OAuth2/OIDC deployments.");
    lines.add("");
    lines.add("Usage:");
    lines.add("  udibo-oauth2 <command>");
    lines.add("");
    lines.add("Commands:");
    COMMANDS.forEach((name, entry) -> lines.add(String.format(format, name, entry.summary())));
    lines.add("");
    lines.add("Options:");
    lines.add(
        String.format(
            format, "-h, --help", "Show this help, or a command's options after its name."));
    lines.add(String.format(format, "-V, --version", "Show the version."));
    return String.join("\n", lines);
  }
}

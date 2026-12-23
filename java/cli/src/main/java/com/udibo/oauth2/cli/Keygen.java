package com.udibo.oauth2.cli;

import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import java.io.PrintStream;
import java.util.List;
import java.util.stream.Collectors;

/**
 * The {@code oidc keygen} command: the signing key an OIDC provider persists as {@code
 * OIDC_SIGNING_KEY}, ES256 unless {@code --alg} asks otherwise.
 */
final class Keygen {
  private static final String GUIDANCE =
      """
      Store the JWK printed on stdout as the OIDC_SIGNING_KEY secret in your
      production secret store. It contains private key material: never commit it,
      never paste it into a log, and give every instance the same value so they
      all sign consistently.

      Leave OIDC_SIGNING_KEY unset in dev and test — the server falls back to an
      ephemeral per-process key there.\
      """;

  private Keygen() {}

  static String help() {
    return String.join(
        "\n",
        "Usage: udibo-oauth2 oidc keygen [--alg <" + Arguments.algorithmNames("|") + ">]",
        "",
        "Prints a new private signing JWK as one line on stdout, for the",
        "OIDC_SIGNING_KEY secret, and guidance on stderr. Writes nothing to disk.",
        "",
        "Options:",
        "  --alg <alg>  The key's algorithm. Default: ES256.");
  }

  static void run(List<String> args, PrintStream out, PrintStream err) throws CommandException {
    SigningAlgorithm alg = parse(args);
    SigningKey key;
    try {
      key = SigningKey.generate(alg);
    } catch (IllegalArgumentException e) {
      throw new CommandException(String.valueOf(e.getMessage()));
    }
    out.println(key.exportJwk().expose());
    out.flush();
    err.println(
        "Generated an " + alg + " OIDC signing key (kid " + key.kid() + ").\n\n" + GUIDANCE);
  }

  private static SigningAlgorithm parse(List<String> args) throws CommandException {
    if (args.isEmpty()) {
      return SigningAlgorithm.ES256;
    }
    List<String> parts =
        args.size() == 1 && args.get(0).startsWith("--alg=")
            ? List.of("--alg", args.get(0).substring("--alg=".length()))
            : args;
    if (!parts.get(0).equals("--alg") || parts.size() != 2) {
      throw new CommandException(
          "oidc keygen takes only --alg <"
              + Arguments.algorithmNames("|")
              + ">, got: "
              + args.stream().map(Arguments::shown).collect(Collectors.joining(" ")));
    }
    String value = parts.get(1);
    return SigningAlgorithm.fromValue(value)
        .orElseThrow(() ->
            new CommandException(
                "oidc keygen --alg must be one of "
                    + Arguments.algorithmNames(", ")
                    + ", got: "
                    + Arguments.shown(value)));
  }
}

package com.udibo.oauth2.cli;

import com.udibo.oauth2.SigningAlgorithm;
import java.util.Arrays;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Argument helpers every command shares. */
final class Arguments {
  private static final Pattern SHOWN = Pattern.compile("[\\w.+-]{1,32}");
  private static final Pattern JSON_START = Pattern.compile("^\\s*[\\[{].*", Pattern.DOTALL);

  private Arguments() {}

  /**
   * An argument as an error message may repeat it. Only a short value of plain characters, such as
   * a flag, an algorithm name or a number, is repeated; anything else may be a pasted key and is
   * replaced by a placeholder.
   */
  static String shown(String value) {
    return SHOWN.matcher(value).matches() ? value : "(not shown)";
  }

  /** Whether a command-line value starts like a JSON object or array. */
  static boolean looksLikeJson(String value) {
    return JSON_START.matcher(value).matches();
  }

  /** The signing algorithms' names joined by {@code separator}. */
  static String algorithmNames(String separator) {
    return Arrays.stream(SigningAlgorithm.values())
        .map(SigningAlgorithm::value)
        .collect(Collectors.joining(separator));
  }
}

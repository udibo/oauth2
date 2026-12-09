package com.udibo.oauth2;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The bundled Public Suffix List, as a {@link RedirectUris.IsPublicSuffix}.
 *
 * <p>A public suffix is a domain you can only register names under, never at: {@code com}, {@code
 * co.uk}, {@code deno.net}, {@code s3.amazonaws.com}. The authorization server needs the
 * distinction to bound a wildcard redirect URI, since everything a wildcard covers must belong to
 * one registrant. Wire it where you build the authorization server:
 *
 * <pre>{@code
 * RedirectUris.match(registered, redirectUri, PublicSuffixList::isPublicSuffix);
 * }</pre>
 *
 * <p>The snapshot covers the ICANN and private sections, and is the same one the TypeScript port
 * bundles. It loads from the module's resources the first time it is used.
 */
public final class PublicSuffixList {
  private PublicSuffixList() {}

  /**
   * Where the snapshot came from, when, and what it hashed to.
   *
   * @param source the upstream file the snapshot was generated from
   * @param retrieved the date the snapshot was taken, as {@code YYYY-MM-DD}
   * @param sha256 SHA-256 of the upstream file, hex encoded
   * @param ruleCount how many rules the snapshot holds
   */
  public record ListInfo(String source, String retrieved, String sha256, int ruleCount) {
    /** Checks the fields. */
    public ListInfo {
      Objects.requireNonNull(source, "source");
      Objects.requireNonNull(retrieved, "retrieved");
      Objects.requireNonNull(sha256, "sha256");
    }
  }

  private record Loaded(ListInfo info, Set<String> rules) {}

  private static final class Holder {
    static final Loaded SNAPSHOT = load();
  }

  private static Loaded load() {
    InputStream in = PublicSuffixList.class.getResourceAsStream("public-suffix-list.txt");
    if (in == null) {
      throw new IllegalStateException("the bundled public-suffix-list.txt is missing");
    }
    Map<String, String> header = new HashMap<>();
    Set<String> rules = new HashSet<>();
    try (BufferedReader reader =
        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
      String line;
      while ((line = reader.readLine()) != null) {
        if (line.startsWith("#")) {
          int colon = line.indexOf(": ");
          if (colon > 0) {
            header.put(line.substring(2, colon), line.substring(colon + 2));
          }
        } else if (!line.isEmpty()) {
          rules.add(line);
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    ListInfo info =
        new ListInfo(
            Objects.requireNonNull(header.get("source"), "source"),
            Objects.requireNonNull(header.get("retrieved"), "retrieved"),
            Objects.requireNonNull(header.get("sha256"), "sha256"),
            Integer.parseInt(Objects.requireNonNull(header.get("ruleCount"), "ruleCount")));
    if (info.ruleCount() != rules.size()) {
      throw new IllegalStateException("the bundled public-suffix-list.txt is incomplete");
    }
    return new Loaded(info, Set.copyOf(rules));
  }

  /**
   * Where the bundled snapshot came from.
   *
   * @return the snapshot's source, date, hash and rule count
   */
  public static ListInfo info() {
    return Holder.SNAPSHOT.info();
  }

  private static String @Nullable [] asciiLabels(String domain) {
    String trimmed = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
    if (trimmed.isEmpty()) {
      return null;
    }
    String ascii;
    if (trimmed.chars().allMatch(c -> c >= '!' && c <= '~')) {
      ascii = trimmed.toLowerCase(Locale.ROOT);
    } else {
      try {
        ascii = IDN.toASCII(trimmed, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
      } catch (IllegalArgumentException e) {
        return null;
      }
    }
    String[] labels = ascii.split("\\.", -1);
    for (String label : labels) {
      if (label.isEmpty()) {
        return null;
      }
    }
    return labels;
  }

  private static String join(String[] labels, int from) {
    return String.join(".", java.util.Arrays.asList(labels).subList(from, labels.length));
  }

  private static int publicSuffixLabelCount(String[] labels) {
    Set<String> list = Holder.SNAPSHOT.rules();
    int matched = 0;
    for (int i = labels.length - 1; i >= 0; i--) {
      String candidate = join(labels, i);
      if (list.contains("!" + candidate)) {
        return labels.length - i - 1;
      }
      if (list.contains(candidate)) {
        matched = labels.length - i;
      } else if (i < labels.length - 1 && list.contains("*." + join(labels, i + 1))) {
        matched = labels.length - i;
      }
    }
    return matched == 0 ? 1 : matched;
  }

  /**
   * Whether a domain is a public suffix: a name others register under rather than a registrable
   * domain someone owns.
   *
   * <p>Implements the publicsuffix.org algorithm against the bundled snapshot, including wildcard
   * rules ({@code *.ck}), exception rules ({@code !www.ck}) and the implicit {@code *} rule that
   * makes any unlisted top-level domain a public suffix. The argument may be Unicode or punycode,
   * upper or lower case, with or without a trailing dot. A host that cannot be normalized (empty,
   * or with an empty label) is reported as a public suffix, so a caller bounding a wildcard fails
   * closed.
   *
   * @param domain the hostname to classify
   * @return {@code true} when the whole domain is a public suffix
   */
  public static boolean isPublicSuffix(String domain) {
    Objects.requireNonNull(domain, "domain");
    String[] labels = asciiLabels(domain);
    if (labels == null) {
      return true;
    }
    return publicSuffixLabelCount(labels) == labels.length;
  }
}

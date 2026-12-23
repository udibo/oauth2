package com.udibo.oauth2.fuzz;

import com.udibo.oauth2.internal.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Seeds each fuzz target's corpus with the strings from the shared vectors that exercise it, so the
 * fuzzer starts from inputs that reach deep checks (as {@code rust/fuzz/seed.ts} does).
 */
public final class SeedCorpus {
  /** Each target's class, by the Rust target's name. */
  public static final Map<String, String> TARGETS =
      Map.of(
          "basic_auth", "com.udibo.oauth2.BasicAuthFuzz",
          "dpop", "com.udibo.oauth2.DpopFuzz",
          "form", "com.udibo.oauth2.FormFuzz",
          "jwt", "com.udibo.oauth2.JwtFuzz",
          "passkey", "com.udibo.oauth2.identity.PasskeyFuzz",
          "phc", "com.udibo.oauth2.identity.PhcFuzz",
          "redirect_uri", "com.udibo.oauth2.RedirectUriFuzz",
          "scope", "com.udibo.oauth2.ScopeFuzz");

  /** The vector files that seed each target. */
  public static final Map<String, List<String>> SEEDS =
      Map.of(
          "jwt", List.of("jws.json"),
          "dpop", List.of("jws.json"),
          "form", List.of("scope.json", "resource-indicator.json", "pkce.json"),
          "basic_auth", List.of("basic-auth.json"),
          "redirect_uri", List.of("redirect-uri.json"),
          "phc", List.of("phc.json", "legacy-password-hashes.json"),
          "scope", List.of("scope.json"),
          "passkey", List.of("passkey-authenticator-data.json"));

  private SeedCorpus() {}

  /**
   * Every string up to 4096 characters in a target's vector files.
   *
   * @param vectors the {@code conformance/vectors} directory
   * @param target the target's name
   * @return the seeds
   * @throws IOException when a vector file cannot be read
   */
  public static Set<String> seeds(Path vectors, String target) throws IOException {
    Set<String> found = new LinkedHashSet<>();
    for (String file : SEEDS.getOrDefault(target, List.of())) {
      strings(Json.parse(Files.readAllBytes(vectors.resolve(file))), found);
    }
    return found;
  }

  private static void strings(@Nullable Object value, Set<String> out) {
    if (value instanceof String text) {
      if (text.length() <= 4096) {
        out.add(text);
      }
    } else if (value instanceof List<?> list) {
      for (Object item : list) {
        strings(item, out);
      }
    } else if (value instanceof Map<?, ?> map) {
      for (Object item : map.values()) {
        strings(item, out);
      }
    }
  }

  /**
   * Writes {@code <corpus>/<target>/<sha1 of the seed>} for every target.
   *
   * @param args the vectors directory and the corpus directory
   * @throws IOException when a file cannot be read or written
   * @throws NoSuchAlgorithmException never: every JDK has SHA-1
   */
  public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
    Path vectors = Path.of(args[0]);
    Path corpus = Path.of(args[1]);
    for (String target : TARGETS.keySet()) {
      Path dir = Files.createDirectories(corpus.resolve(target));
      for (String seed : seeds(vectors, target)) {
        byte[] bytes = seed.getBytes(StandardCharsets.UTF_8);
        String name = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
        Files.write(dir.resolve(name), bytes);
      }
    }
  }
}

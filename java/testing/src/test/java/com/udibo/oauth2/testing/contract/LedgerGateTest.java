package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

/**
 * The Java ledgers: every store contract case is tagged in a Java source or listed in {@code
 * conformance/contracts/untested/java.yaml}, and every shared vector file is loaded by a Java test
 * (through {@code Fixtures.vector} or {@code Fixtures.cases}) or pending on a named issue. Go runs
 * the same gates in {@code contractcoverage}.
 */
class LedgerGateTest {
  private static final Pattern TAG = Pattern.compile("\\[contract:([a-z0-9][a-z0-9/-]*)\\]");

  /** Vector files no Java test loads yet, and the issue that loads each. */
  private static final Map<String, Integer> PENDING_VECTORS =
      Map.ofEntries(
          Map.entry("bff-auth-request-cookie.json", 748),
          Map.entry("bff-cookie-header.json", 748),
          Map.entry("bff-proxy-url.json", 748),
          Map.entry("bff-session-cookie.json", 748),
          Map.entry("check-answer.json", 739),
          Map.entry("legacy-password-hashes.json", 745),
          Map.entry("passkey-authenticator-data.json", 746),
          Map.entry("pbkdf2.json", 745),
          Map.entry("phc.json", 745),
          Map.entry("recovery-codes.json", 745),
          Map.entry("redirect-uri.json", 742),
          Map.entry("totp.json", 745));

  private static Path repository() {
    return Path.of(System.getProperty("udibo.repository.dir", "../.."));
  }

  private static List<Path> javaSources(String kind) {
    try (Stream<Path> paths = Files.walk(repository().resolve("java"))) {
      return paths
          .filter(p -> p.toString().endsWith(".java"))
          .filter(p -> !p.toString().contains("/build/") && !p.toString().contains("/build-deps/"))
          .filter(p -> kind.isEmpty() || p.toString().contains("/src/" + kind + "/"))
          .toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Java sources are read as Latin-1: tags and file names are ASCII, and no byte can fail. */
  private static String read(Path path) {
    return read(path, StandardCharsets.ISO_8859_1);
  }

  private static String read(Path path, java.nio.charset.Charset charset) {
    try {
      return Files.readString(path, charset);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static Object yaml(Path path) {
    return new Load(LoadSettings.builder().build())
        .loadFromString(read(path, StandardCharsets.UTF_8));
  }

  @SuppressWarnings("unchecked")
  private static Set<String> contractIds() throws IOException {
    Set<String> ids = new TreeSet<>();
    try (Stream<Path> files = Files.list(repository().resolve("conformance/contracts"))) {
      for (Path file : files.filter(p -> p.toString().endsWith(".yaml")).toList()) {
        Map<String, Object> suite = (Map<String, Object>) yaml(file);
        for (Map<String, Object> entry : (List<Map<String, Object>>) suite.get("cases")) {
          ids.add((String) entry.get("id"));
        }
      }
    }
    return ids;
  }

  @SuppressWarnings("unchecked")
  private static Set<String> untested() {
    Map<String, Object> file =
        (Map<String, Object>)
            yaml(repository().resolve("conformance/contracts/untested/java.yaml"));
    Object ids = file.get("ids");
    return ids == null ? Set.of() : new TreeSet<>((List<String>) ids);
  }

  @Test
  void everyContractCaseIsTaggedOrListed() throws IOException {
    Set<String> ids = contractIds();
    Set<String> tags = new TreeSet<>();
    for (Path source : javaSources("")) {
      Matcher matcher = TAG.matcher(read(source));
      while (matcher.find()) {
        tags.add(matcher.group(1));
      }
    }
    Set<String> untested = untested();
    List<String> problems = new ArrayList<>();
    for (String id : ids) {
      if (!tags.contains(id) && !untested.contains(id)) {
        problems.add(id + " has no [contract:...] tag in java/ and is not in untested/java.yaml");
      } else if (tags.contains(id) && untested.contains(id)) {
        problems.add(id + " is tagged, so remove it from untested/java.yaml");
      }
    }
    for (String tag : tags) {
      if (!ids.contains(tag)) {
        problems.add("a Java tag names " + tag + ", which no contract suite lists");
      }
    }
    for (String id : untested) {
      if (!ids.contains(id)) {
        problems.add("untested/java.yaml lists " + id + ", which no contract suite lists");
      }
    }
    assertEquals(List.of(), problems);
    assertTrue(tags.contains("discovery-cache/serves-fresh-entry-without-loading"));
  }

  @Test
  void everyVectorFileIsLoadedOrPending() throws IOException {
    StringBuilder tests = new StringBuilder();
    for (Path source : javaSources("test")) {
      tests.append(read(source));
    }
    Map<String, String> problems = new TreeMap<>();
    try (Stream<Path> files = Files.list(repository().resolve("conformance/vectors"))) {
      for (Path file : files.filter(p -> p.toString().endsWith(".json")).toList()) {
        String name = file.getFileName().toString();
        boolean loaded =
            tests.indexOf("vector(\"" + name + "\"") >= 0
                || tests.indexOf("cases(\"" + name + "\"") >= 0;
        boolean pending = PENDING_VECTORS.containsKey(name);
        if (!loaded && !pending) {
          problems.put(name, "no Java test loads it; load it or list it as pending on an issue");
        } else if (loaded && pending) {
          problems.put(name, "a Java test loads it, so remove it from PENDING_VECTORS");
        }
      }
    }
    for (String name : PENDING_VECTORS.keySet()) {
      if (!Files.exists(repository().resolve("conformance/vectors/" + name))) {
        problems.put(name, "PENDING_VECTORS names a vector file that does not exist");
      }
    }
    assertEquals(Map.of(), problems);
  }
}

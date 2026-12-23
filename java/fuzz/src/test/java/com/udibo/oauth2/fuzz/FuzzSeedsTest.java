package com.udibo.oauth2.fuzz;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Runs every fuzz target over its seeds and some random bytes, so a vector that crashes a target
 * fails the normal build; the nightly run fuzzes from there.
 */
class FuzzSeedsTest {
  private static final Path VECTORS =
      Path.of(System.getProperty("udibo.repository.dir"), "conformance", "vectors");

  @Test
  void everyTargetSurvivesItsSeedsAndRandomBytes() throws Exception {
    assertEquals(SeedCorpus.TARGETS.keySet(), SeedCorpus.SEEDS.keySet());
    Random random = new Random(752);
    for (var target : SeedCorpus.TARGETS.entrySet()) {
      Method run = Class.forName(target.getValue()).getMethod("fuzzerTestOneInput", byte[].class);
      Set<String> seeds = SeedCorpus.seeds(VECTORS, target.getKey());
      assertFalse(seeds.isEmpty(), target.getKey() + " has no seeds");
      List<byte[]> inputs = new ArrayList<>();
      for (String seed : seeds) {
        inputs.add(seed.getBytes(StandardCharsets.UTF_8));
      }
      for (int i = 0; i < 200; i++) {
        byte[] bytes = new byte[random.nextInt(64)];
        random.nextBytes(bytes);
        inputs.add(bytes);
      }
      for (byte[] input : inputs) {
        try {
          run.invoke(null, (Object) input);
        } catch (InvocationTargetException e) {
          throw new AssertionError(
              target.getKey() + " failed on " + new String(input, StandardCharsets.UTF_8),
              e.getCause());
        }
      }
    }
  }

  /** Inputs the fuzzer found, replayed so a fix stays fixed. */
  @Test
  void pastFindingsStayFixed() throws Exception {
    Method run =
        Class.forName(SeedCorpus.TARGETS.get("redirect_uri"))
            .getMethod("fuzzerTestOneInput", byte[].class);
    // Loopback spellings that once matched (oauth2 issue 1062); every port now refuses them.
    for (String input : List.of("http://@127.0.0.1:080/callback", "http://@127.1.:0/callback")) {
      run.invoke(null, (Object) input.getBytes(StandardCharsets.UTF_8));
    }
  }
}

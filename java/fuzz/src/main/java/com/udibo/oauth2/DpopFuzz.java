package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;

/** Fuzzes DPoP proof verification against a fixed target. */
public final class DpopFuzz {
  private static final DpopVerifier.Target TARGET =
      new DpopVerifier.Target("GET", "https://api.example.com/resource", Secret.of("token"), null);

  private DpopFuzz() {}

  /**
   * One input.
   *
   * @param input the {@code DPoP} header value, as UTF-8
   * @throws Exception a failure of the replay store, which the memory store never has
   */
  public static void fuzzerTestOneInput(byte[] input) throws Exception {
    DpopVerifier verifier =
        DpopVerifier.builder().replayStore(MemoryDpopReplayStore.create()).build();
    try {
      verifier.verify(new String(input, StandardCharsets.UTF_8), TARGET);
    } catch (OAuth2Exception e) {
      // Refused: the expected answer for almost every input.
    }
  }
}

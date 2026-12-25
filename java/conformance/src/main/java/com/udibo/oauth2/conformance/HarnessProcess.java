package com.udibo.oauth2.conformance;

import java.io.IOException;

/**
 * The command line every harness shares.
 *
 * @param port the port to listen on, 0 for any free one
 * @param exitWithStdin whether the harness exits once its standard input closes
 */
record HarnessProcess(int port, boolean exitWithStdin) {
  static HarnessProcess parse(String[] args) {
    int port = 0;
    boolean exitWithStdin = false;
    for (int i = 0; i < args.length; i++) {
      if (args[i].equals("--port") && i + 1 < args.length) {
        port = Integer.parseInt(args[++i]);
      } else if (args[i].equals("--exit-with-stdin")) {
        exitWithStdin = true;
      }
    }
    return new HarnessProcess(port, exitWithStdin);
  }

  /** Announces {@code origin} to the runner and, when asked to, starts watching standard input. */
  void listening(String origin) {
    System.out.println("Listening on " + origin);
    System.out.flush();
    if (exitWithStdin) {
      Thread.ofVirtual()
          .start(() -> {
            try {
              while (System.in.read() >= 0) {
                // keep reading until the runner closes standard input
              }
            } catch (IOException e) {
              // fall through to exit
            }
            System.exit(0);
          });
    }
  }
}

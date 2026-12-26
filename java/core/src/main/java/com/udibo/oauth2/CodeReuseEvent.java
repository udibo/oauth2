package com.udibo.oauth2;

import java.util.Objects;

/**
 * A spent authorization code was presented again and the tokens issued from it were revoked (RFC
 * 6749 §4.1.2).
 *
 * @param codeHash the SHA-256 of the code, in lowercase hex, so the code itself is never reported
 * @param client the client that presented it
 * @param <TClient> the application's client type
 */
public record CodeReuseEvent<TClient extends Client>(String codeHash, TClient client) {
  /** Checks the fields. */
  public CodeReuseEvent {
    Objects.requireNonNull(codeHash, "codeHash");
    Objects.requireNonNull(client, "client");
  }
}

package com.udibo.oauth2.snippets;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;
import com.udibo.oauth2.bff.SessionStore;
import java.time.Duration;

/** Javadoc samples for the BFF session stores. */
final class SessionStoreSnippets {
  private SessionStoreSnippets() {}

  static SessionStore encrypted() {
    // @start region="encrypted-cookie"
    SessionStore store =
        EncryptedCookieSessionStore.builder(Secret.of(System.getenv("SESSION_SECRET")))
            .previousSecret(Secret.of(System.getenv("SESSION_SECRET_OLD")))
            .keyContext("https://app.example")
            .maxAge(Duration.ofDays(7))
            .build();
    // @end
    return store;
  }
}

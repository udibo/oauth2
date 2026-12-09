/**
 * OAuth 2.0 and OpenID Connect for Java: models, errors and values, the direct client, the resource
 * server and the authorization server. The port of {@code @udibo/oauth2}; see the repository's
 * {@code java/PORTING.md}.
 */
// The name follows the artifact and the other ports (rule 22), so the "oauth2" digit stays.
@SuppressWarnings("module")
module com.udibo.oauth2 {
  requires transitive com.udibo.httperror;
  requires static transitive org.jspecify;
  requires java.net.http;
  requires tools.jackson.core;

  exports com.udibo.oauth2;
  exports com.udibo.oauth2.bff;
  exports com.udibo.oauth2.crypto;
  exports com.udibo.oauth2.http;
  // The identity module reads JSON and imports JWKs (passkeys, external sign-in) with these, the
  // CLI reads and writes key set files, and the testing kit's fake tenant reads and writes JSON.
  exports com.udibo.oauth2.internal to
      com.udibo.oauth2.identity,
      com.udibo.oauth2.testing,
      com.udibo.oauth2.cli;
}

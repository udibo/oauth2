package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.internal.Json;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The per-attempt state {@link ExternalAuthFlow#start} returns. Keep it in a sealed (encrypted and
 * authenticated) cookie or the server session, and hand it back to {@link ExternalAuthFlow#finish}.
 * {@link #toJson()} writes the TypeScript package's stored JSON shape and {@link #fromJson} reads
 * it back.
 *
 * @param state the CSRF token the provider echoes as the callback {@code state}
 * @param codeVerifier the PKCE code verifier, when the provider uses PKCE
 * @param nonce the OIDC nonce, when the provider uses one
 * @param provider the provider the attempt was started with
 * @param redirectUri the redirect URI the authorization request was built with
 * @param createdAt when the attempt started, in milliseconds since the Unix epoch
 */
public record ExternalAuthTransient(
    String state,
    @Nullable Secret codeVerifier,
    @Nullable String nonce,
    String provider,
    String redirectUri,
    long createdAt) {
  /**
   * Checks the fields.
   *
   * @param state the CSRF token
   * @param codeVerifier the PKCE code verifier, or {@code null}
   * @param nonce the OIDC nonce, or {@code null}
   * @param provider the provider id
   * @param redirectUri the redirect URI
   * @param createdAt the start time in epoch milliseconds
   */
  public ExternalAuthTransient {
    Objects.requireNonNull(state, "state");
    Objects.requireNonNull(provider, "provider");
    Objects.requireNonNull(redirectUri, "redirectUri");
  }

  /**
   * The stored JSON form ({@code state}, {@code codeVerifier}, {@code nonce}, {@code provider},
   * {@code redirectUri}, {@code createdAt}), with absent members left out. It holds the PKCE
   * verifier, so it is a {@link Secret}: store it only where the browser cannot read or change it.
   *
   * @return the JSON text
   */
  public Secret toJson() {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("state", state);
    Secret verifier = codeVerifier;
    if (verifier != null) {
      json.put("codeVerifier", verifier.expose());
    }
    String attemptNonce = nonce;
    if (attemptNonce != null) {
      json.put("nonce", attemptNonce);
    }
    json.put("provider", provider);
    json.put("redirectUri", redirectUri);
    json.put("createdAt", createdAt);
    return Secret.of(Json.write(json));
  }

  /**
   * Reads the stored JSON form back.
   *
   * @param json the JSON text {@link #toJson()} wrote
   * @return the transient
   * @throws IllegalArgumentException when the text is not that shape
   */
  public static ExternalAuthTransient fromJson(Secret json) {
    Object parsed = Json.parse(json.expose());
    if (!(parsed instanceof Map<?, ?> map)
        || !(map.get("state") instanceof String state)
        || !(map.get("provider") instanceof String provider)
        || !(map.get("redirectUri") instanceof String redirectUri)
        || !(map.get("createdAt") instanceof Long createdAt)) {
      throw new IllegalArgumentException("not a stored external sign-in transient");
    }
    Object verifier = map.get("codeVerifier");
    Object nonce = map.get("nonce");
    if ((verifier != null && !(verifier instanceof String))
        || (nonce != null && !(nonce instanceof String))) {
      throw new IllegalArgumentException("not a stored external sign-in transient");
    }
    return new ExternalAuthTransient(
        state,
        verifier == null ? null : Secret.of((String) verifier),
        (String) nonce,
        provider,
        redirectUri,
        createdAt);
  }
}

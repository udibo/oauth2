package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.isSuccess;
import static com.udibo.oauth2.identity.external.ExternalShared.quoteProviderValue;
import static com.udibo.oauth2.identity.external.ExternalShared.sanitizeProviderText;

import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Base64Url;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * One provider's ID token keys: a JWKS fetched from a URL and cached for {@link #JWKS_TTL}. A token
 * whose {@code kid} the cached set lacks fetches the set again, at most once every {@link
 * #UNKNOWN_KID_REFETCH_INTERVAL}; a failed fetch refuses the token, keeps the cached set, and is
 * not retried within that interval. Concurrent callers share one fetch. Every refusal is the
 * provider's {@code provider_error}.
 */
final class ProviderKeySet {
  /** How long a fetched JWKS is used before it is fetched again. */
  static final Duration JWKS_TTL = Duration.ofHours(1);

  /** The least time between two fetches for an unknown {@code kid}, or after a failure. */
  static final Duration UNKNOWN_KID_REFETCH_INTERVAL = Duration.ofSeconds(30);

  /** The most bytes a JWKS response may have. */
  static final int MAX_JWKS_BYTES = 256 * 1024;

  /** The most keys a JWKS may hold. */
  static final int MAX_JWKS_KEYS = 128;

  /** The deadline on a JWKS request. */
  static final Duration JWKS_REQUEST_TIMEOUT = Duration.ofSeconds(10);

  /** The algorithms an ID token may be signed with. */
  static final List<String> DEFAULT_ALGORITHMS = List.of("ES256", "RS256");

  private static final Set<String> KNOWN = Set.of("ES256", "RS256");

  private final String provider;
  private final String label;
  private final List<String> algorithms;
  private final boolean requireKid;
  private final HttpTransport transport;
  private final Clock clock;
  private final ReentrantLock fetching = new ReentrantLock();
  private final ReentrantLock state = new ReentrantLock();
  private @Nullable List<Map<String, @Nullable Object>> keys;
  private @Nullable Instant fetchedAt;
  private @Nullable Instant attempted;
  private boolean failed;
  private long generation;

  ProviderKeySet(
      String provider,
      String label,
      List<String> algorithms,
      boolean requireKid,
      HttpTransport transport,
      Clock clock) {
    if (algorithms.isEmpty() || !KNOWN.containsAll(algorithms)) {
      throw new IllegalArgumentException("ID token algorithms must be ES256 or RS256");
    }
    this.provider = provider;
    this.label = label;
    this.algorithms = List.copyOf(algorithms);
    this.requireKid = requireKid;
    this.transport = transport;
    this.clock = clock;
  }

  private ExternalAuthException rejected(String message) {
    return new ExternalAuthException(provider, ExternalAuthErrorCode.PROVIDER_ERROR, message);
  }

  private ExternalAuthException rejected(String message, Throwable cause) {
    return new ExternalAuthException(
        provider, ExternalAuthErrorCode.PROVIDER_ERROR, message, cause);
  }

  private Duration age(Instant at) {
    Duration age = Duration.between(at, clock.instant());
    return age.isNegative() ? Duration.ZERO : age;
  }

  private ExternalAuthException unavailable() {
    return rejected(
        label
            + "'s JWKS endpoint failed less than "
            + UNKNOWN_KID_REFETCH_INTERVAL.toSeconds()
            + "s ago; not asking again yet.");
  }

  private List<Map<String, @Nullable Object>> download(String jwksUri)
      throws ExternalAuthException, InterruptedException {
    String source = label + "'s JWKS endpoint";
    HttpRequest request;
    try {
      request =
          HttpRequest.builder("GET", URI.create(jwksUri))
              .header("accept", "application/json")
              .build();
    } catch (IllegalArgumentException e) {
      throw rejected(source + " is not a usable URL.", e);
    }
    HttpResponse response;
    try {
      response = transport.send(request, new HttpLimits(JWKS_REQUEST_TIMEOUT, MAX_JWKS_BYTES));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      if (e instanceof HttpTransportException transportError
          && transportError.kind() == HttpTransportException.Kind.RESPONSE_TOO_LARGE) {
        throw rejected(
            source
                + " response exceeded "
                + MAX_JWKS_BYTES
                + " bytes — refusing to parse a response this large.",
            e);
      }
      throw rejected(
          "could not reach " + source + " (" + ExternalShared.describe(e) + "). Try again.", e);
    }
    if (!isSuccess(response.status())) {
      throw rejected(source + " responded with HTTP " + response.status() + ".");
    }
    Object document;
    try {
      document = Json.parse(response.body());
    } catch (Json.JsonException e) {
      throw rejected(source + " returned invalid JSON (" + ExternalShared.describe(e) + ").", e);
    }
    if (!(document instanceof Map<?, ?> object) || !(object.get("keys") instanceof List<?> list)) {
      throw rejected(source + " has no \"keys\" array.");
    }
    if (list.size() > MAX_JWKS_KEYS) {
      throw rejected(source + " has more than " + MAX_JWKS_KEYS + " keys.");
    }
    List<Map<String, @Nullable Object>> published = new ArrayList<>();
    for (Object item : list) {
      if (item instanceof Map<?, ?>) {
        @SuppressWarnings("unchecked")
        Map<String, @Nullable Object> jwk = (Map<String, @Nullable Object>) item;
        published.add(jwk);
      }
    }
    return List.copyOf(published);
  }

  private List<Map<String, @Nullable Object>> fetch(String jwksUri, long seen)
      throws ExternalAuthException, InterruptedException {
    fetching.lockInterruptibly();
    try {
      state.lock();
      try {
        if (generation != seen) {
          List<Map<String, @Nullable Object>> current = keys;
          if (current != null && !failed) {
            return current;
          }
          throw unavailable();
        }
      } finally {
        state.unlock();
      }
      Instant started = clock.instant();
      List<Map<String, @Nullable Object>> downloaded = null;
      ExternalAuthException failure = null;
      try {
        downloaded = download(jwksUri);
      } catch (ExternalAuthException e) {
        failure = e;
      }
      state.lock();
      try {
        generation++;
        attempted = started;
        failed = downloaded == null;
        if (downloaded != null) {
          keys = downloaded;
          fetchedAt = started;
        }
      } finally {
        state.unlock();
      }
      if (downloaded == null) {
        throw java.util.Objects.requireNonNull(failure);
      }
      return downloaded;
    } finally {
      fetching.unlock();
    }
  }

  private List<Map<String, @Nullable Object>> keys(String jwksUri)
      throws ExternalAuthException, InterruptedException {
    long seen;
    state.lock();
    try {
      List<Map<String, @Nullable Object>> current = keys;
      Instant at = fetchedAt;
      if (current != null && at != null && age(at).compareTo(JWKS_TTL) < 0) {
        return current;
      }
      Instant tried = attempted;
      if (failed && tried != null && age(tried).compareTo(UNKNOWN_KID_REFETCH_INTERVAL) < 0) {
        throw unavailable();
      }
      seen = generation;
    } finally {
      state.unlock();
    }
    return fetch(jwksUri, seen);
  }

  private @Nullable List<Map<String, @Nullable Object>> refetchForUnknownKid(String jwksUri)
      throws InterruptedException {
    long seen;
    state.lock();
    try {
      Instant tried = attempted;
      if (tried != null && age(tried).compareTo(UNKNOWN_KID_REFETCH_INTERVAL) < 0) {
        return null;
      }
      seen = generation;
    } finally {
      state.unlock();
    }
    try {
      return fetch(jwksUri, seen);
    } catch (ExternalAuthException e) {
      return null;
    }
  }

  private Map<String, @Nullable Object> decodeSegment(String segment, String name)
      throws ExternalAuthException {
    String message = label + " returned a malformed id_token " + name + ".";
    if (segment.isEmpty()) {
      throw rejected(message);
    }
    try {
      return Json.parseObject(Base64Url.decodeStrict(segment));
    } catch (IllegalArgumentException e) {
      throw rejected(message, e);
    }
  }

  /**
   * The claims of {@code idToken} once its signature verifies against the JWKS at {@code jwksUri}.
   * Only the signature, {@code alg}, {@code typ} (when present, JWT), {@code crit} (refused) and
   * {@code kid} are checked here; {@link IdTokenClaimCheck} checks the claims.
   */
  Map<String, @Nullable Object> verify(String jwksUri, String idToken)
      throws ExternalAuthException, InterruptedException {
    String[] parts = idToken.split("\\.", -1);
    if (parts.length != 3) {
      throw rejected(label + " returned a malformed id_token.");
    }
    Map<String, @Nullable Object> header = decodeSegment(parts[0], "header");
    Map<String, @Nullable Object> claims = decodeSegment(parts[1], "payload");
    byte[] signature;
    try {
      signature = Base64Url.decodeStrict(parts[2]);
    } catch (IllegalArgumentException e) {
      signature = new byte[0];
    }
    if (signature.length == 0) {
      throw rejected(label + " returned an id_token with a malformed signature.");
    }
    Object algValue = header.get("alg");
    if (!(algValue instanceof String alg) || !algorithms.contains(alg)) {
      throw rejected(
          label
              + "'s id_token is signed with \""
              + quoteProviderValue(algValue, header.containsKey("alg"))
              + "\", which is not one of "
              + String.join(", ", algorithms)
              + ".");
    }
    if (header.containsKey("crit")) {
      throw rejected(label + "'s id_token has a \"crit\" header, which is refused.");
    }
    if (header.containsKey("typ")) {
      Object typ = header.get("typ");
      String name = typ instanceof String text ? text.toLowerCase(Locale.ROOT) : null;
      if (!"jwt".equals(name) && !"application/jwt".equals(name)) {
        throw rejected(
            label
                + "'s id_token has typ \""
                + quoteProviderValue(typ, true)
                + "\"; an ID token's typ, when present, is JWT.");
      }
    }
    String kid = null;
    if (header.containsKey("kid")) {
      if (!(header.get("kid") instanceof String text)) {
        throw rejected(label + "'s id_token has a \"kid\" that is not a string.");
      }
      kid = text.isEmpty() && requireKid ? null : text;
    }
    if (requireKid && kid == null) {
      throw rejected(
          label
              + "'s id_token header has no \"kid\" — refusing to bind it to an arbitrary JWKS"
              + " key.");
    }
    List<Jwk.JwsKey> set = candidates(keys(jwksUri), alg, kid);
    if (set.isEmpty() && kid != null) {
      List<Map<String, @Nullable Object>> refreshed = refetchForUnknownKid(jwksUri);
      if (refreshed != null) {
        set = candidates(refreshed, alg, kid);
      }
    }
    if (set.isEmpty()) {
      String withKid = kid == null ? "" : " with kid \"" + sanitizeProviderText(kid) + "\"";
      throw rejected(
          label
              + "'s JWKS has no "
              + alg
              + " key"
              + withKid
              + " — the id_token was signed by a key "
              + label
              + " does not publish.");
    }
    for (Jwk.JwsKey key : set) {
      if (Jws.verifySignature(idToken, key).isPresent()) {
        return claims;
      }
    }
    throw rejected(label + "'s id_token signature did not verify against its JWKS.");
  }

  private static List<Jwk.JwsKey> candidates(
      List<Map<String, @Nullable Object>> keys, String alg, @Nullable String kid) {
    List<Jwk.JwsKey> found = new ArrayList<>();
    for (Map<String, @Nullable Object> jwk : keys) {
      if (kid != null && !kid.equals(jwk.get("kid"))) {
        continue;
      }
      if (jwk.containsKey("alg") && !alg.equals(jwk.get("alg"))) {
        continue;
      }
      if (jwk.containsKey("use") && !"sig".equals(jwk.get("use"))) {
        continue;
      }
      if (jwk.containsKey("key_ops")
          && !(jwk.get("key_ops") instanceof List<?> ops && ops.contains("verify"))) {
        continue;
      }
      if (jwk.containsKey("d") || jwk.containsKey("priv")) {
        continue;
      }
      try {
        Jwk.JwsKey key = Jwk.importPublic(jwk);
        if (key.alg().equals(alg)) {
          found.add(key);
        }
      } catch (IllegalArgumentException e) {
        // Not a usable key for this algorithm: skip it.
      }
    }
    return found;
  }
}

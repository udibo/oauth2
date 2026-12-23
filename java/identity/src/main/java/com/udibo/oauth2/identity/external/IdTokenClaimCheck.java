package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.quoteProviderValue;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * OpenID Connect Core 1.0 section 3.1.3.7 claim checks, in order: {@code iss}, {@code aud}, {@code
 * azp} (when {@code aud} has several values or {@code azp} is present), {@code exp} (required),
 * {@code iat} (required) and {@code nbf} (when present), neither further ahead than the tolerance,
 * then {@code nonce} when one was sent. The signature must already be verified.
 */
final class IdTokenClaimCheck {
  private IdTokenClaimCheck() {}

  /**
   * Refuses claims that break a rule: {@code nonce_mismatch} for the nonce, {@code provider_error}
   * for any other.
   */
  static void check(
      String provider,
      Map<String, @Nullable Object> claims,
      String issuer,
      String clientId,
      @Nullable String expectedNonce,
      AzpPolicy azp,
      Duration leeway,
      Instant now)
      throws ExternalAuthException {
    Object iss = claims.get("iss");
    if (!issuer.equals(iss)) {
      throw fail(
          provider,
          "id_token \"iss\" is \""
              + quote(claims, "iss")
              + "\" but the expected issuer is \""
              + issuer
              + "\" — the token was issued by a different provider, or the configured issuer points"
              + " at a proxy or the wrong tenant.");
    }
    Object aud = claims.get("aud");
    boolean audienceOk =
        aud instanceof String one
            ? one.equals(clientId)
            : aud instanceof List<?> many && many.contains(clientId);
    if (!audienceOk) {
      throw fail(
          provider,
          "id_token \"aud\" ("
              + quote(claims, "aud")
              + ") does not include clientId \""
              + clientId
              + "\" — the token was issued to a different client registration.");
    }
    int audiences = aud instanceof List<?> many ? many.size() : 1;
    if (azp == AzpPolicy.CONDITIONAL
        && (audiences > 1 || claims.containsKey("azp"))
        && !clientId.equals(claims.get("azp"))) {
      throw fail(
          provider,
          "id_token \"azp\" ("
              + quote(claims, "azp")
              + ") is not this clientId \""
              + clientId
              + "\" — the token's authorized party is a different client (OpenID Connect Core"
              + " §3.1.3.7).");
    }
    long nowSeconds = Math.floorDiv(now.toEpochMilli(), 1000L);
    double exp = number(claims.get("exp"));
    if (Double.isNaN(exp)
        || !Double.isFinite(exp + leeway.toSeconds())
        || nowSeconds >= exp + leeway.toSeconds()) {
      throw fail(
          provider,
          "id_token is expired or has no \"exp\" claim (exp="
              + quote(claims, "exp")
              + ") — reject per OpenID Connect Core §3.1.3.7. Ask the user to start again.");
    }
    double latest = (double) nowSeconds + leeway.toSeconds();
    for (String name : List.of("iat", "nbf")) {
      if (!claims.containsKey(name)) {
        if (name.equals("iat")) {
          throw fail(
              provider, "id_token has no \"iat\" claim, which OpenID Connect Core §2 requires.");
        }
        continue;
      }
      double time = number(claims.get(name));
      if (Double.isNaN(time) || time > latest) {
        throw fail(
            provider,
            "id_token \""
                + name
                + "\" ("
                + quote(claims, name)
                + ") is not a time at or before now plus "
                + leeway.toSeconds()
                + "s of clock tolerance — the provider's clock is wrong, or the token is not valid"
                + " yet.");
      }
    }
    if (expectedNonce != null) {
      if (!(claims.get("nonce") instanceof String nonce)
          || !Crypto.timingSafeEqual(nonce, expectedNonce)) {
        throw new ExternalAuthException(
            provider,
            ExternalAuthErrorCode.NONCE_MISMATCH,
            "id_token \"nonce\" does not match this sign-in attempt — possible token replay or a"
                + " mixed-up callback. Ask the user to start again.");
      }
    }
  }

  private static double number(@Nullable Object value) {
    return value instanceof Number number ? number.doubleValue() : Double.NaN;
  }

  private static String quote(Map<String, @Nullable Object> claims, String name) {
    return quoteProviderValue(claims.get(name), claims.containsKey(name));
  }

  private static ExternalAuthException fail(String provider, String message) {
    return new ExternalAuthException(provider, ExternalAuthErrorCode.PROVIDER_ERROR, message);
  }
}

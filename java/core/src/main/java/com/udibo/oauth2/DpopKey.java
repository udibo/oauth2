package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.internal.Hosts;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import com.udibo.oauth2.internal.Keys;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * An ES256 key that signs DPoP proofs (RFC 9449). Keep one for as long as the tokens bound to it
 * live; a new key cannot use them.
 *
 * <p>{@code toString} prints the thumbprint, never the private key.
 */
public final class DpopKey {
  private final Jwk.JwsKey signing;
  private final Map<String, Object> publicJwk;
  private final String thumbprint;

  private DpopKey(Map<String, ? extends @Nullable Object> privateJwk) {
    Object alg = privateJwk.get("alg");
    if ((alg != null && !"ES256".equals(alg))
        || !"EC".equals(privateJwk.get("kty"))
        || !"P-256".equals(privateJwk.get("crv"))) {
      throw new IllegalArgumentException("DPoP requires a P-256 key");
    }
    Map<String, @Nullable Object> withAlg = new LinkedHashMap<>(privateJwk);
    withAlg.put("alg", "ES256");
    withAlg.remove("kid");
    this.signing = Jwk.importPrivate(withAlg);
    Map<String, Object> pub = Keys.publicJwk(withAlg);
    Map<String, Object> members = new LinkedHashMap<>();
    for (String name : new String[] {"kty", "crv", "x", "y"}) {
      members.put(name, pub.get(name));
    }
    this.publicJwk = java.util.Collections.unmodifiableMap(members);
    this.thumbprint = Jwk.thumbprint(publicJwk);
  }

  /**
   * A new random key.
   *
   * @return the key
   */
  public static DpopKey generate() {
    return new DpopKey(Keys.generate("ES256"));
  }

  /**
   * A key from a private P-256 JWK ({@code kty} {@code EC}, {@code crv} {@code P-256}, with {@code
   * d}), such as one the application keeps between restarts.
   *
   * @param privateJwk the private JWK's members
   * @return the key
   * @throws IllegalArgumentException when the JWK is not a valid private P-256 key
   */
  public static DpopKey fromJwk(Map<String, ? extends @Nullable Object> privateJwk) {
    return new DpopKey(privateJwk);
  }

  /**
   * The public JWK sent in each proof: {@code kty}, {@code crv}, {@code x} and {@code y}.
   *
   * @return the public JWK, unmodifiable
   */
  public Map<String, Object> publicJwk() {
    return publicJwk;
  }

  /**
   * The RFC 7638 SHA-256 thumbprint, the {@code jkt} a bound token names.
   *
   * @return the thumbprint, base64url
   */
  public String thumbprint() {
    return thumbprint;
  }

  /**
   * Signs a proof for one request: a fresh {@code jti}, {@code htm}, {@code htu} (the target
   * without query or fragment, with its host lowercased and a default port dropped), {@code iat},
   * and {@code ath} and {@code nonce} when given.
   *
   * @param method the HTTP method
   * @param target the request URL, {@code http} or {@code https}
   * @param accessToken the access token the request carries, or {@code null}
   * @param nonce the server's DPoP nonce, or {@code null}
   * @param clock the time source for {@code iat}
   * @return the compact proof
   * @throws IllegalArgumentException when the method is empty or the target is not a valid URL
   */
  public String proof(
      String method,
      String target,
      @Nullable Secret accessToken,
      @Nullable String nonce,
      Clock clock) {
    if (method.isEmpty()) {
      throw new IllegalArgumentException("a method is required");
    }
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("typ", "dpop+jwt");
    header.put("alg", "ES256");
    header.put("jwk", publicJwk);
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("jti", Crypto.randomToken());
    claims.put("htm", method);
    claims.put("htu", htu(target));
    claims.put("iat", Expiry.epochSeconds(clock));
    if (accessToken != null) {
      claims.put("ath", accessTokenHash(accessToken));
    }
    if (nonce != null) {
      claims.put("nonce", nonce);
    }
    return Jws.sign(header, claims, signing);
  }

  /** The {@code ath} for an access token: base64url SHA-256 of its ASCII text. */
  static String accessTokenHash(Secret accessToken) {
    try {
      return Crypto.base64urlEncode(
          MessageDigest.getInstance("SHA-256")
              .digest(accessToken.expose().getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }

  /** The {@code htu} for a target URL (RFC 9449 section 4.2): no query or fragment. */
  static String htu(String target) {
    URI uri;
    try {
      uri = new URI(target);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("invalid proof target", e);
    }
    String scheme = uri.getScheme();
    String host = uri.getHost();
    if (host == null
        || uri.getRawUserInfo() != null
        || target.indexOf('\\') >= 0
        || !("https".equals(scheme) || "http".equals(scheme))
        || Hosts.parse(host) instanceof Hosts.Invalid) {
      throw new IllegalArgumentException("invalid proof target");
    }
    int port = uri.getPort();
    boolean defaultPort = port == -1 || ("https".equals(scheme) ? port == 443 : port == 80);
    String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
    return scheme + "://" + host.toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port) + path;
  }

  /**
   * The thumbprint; never the private key.
   *
   * @return text safe to log
   */
  @Override
  public String toString() {
    return "DpopKey[" + thumbprint + "]";
  }
}

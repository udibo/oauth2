package com.udibo.oauth2.spring;

import java.time.Duration;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Settings under {@code udibo.oauth2.resource-server}. With {@code issuer} and {@code audience}
 * set, the starter builds a JWKS access token reader and a resource server from them; an
 * application that declares its own {@code TokenReader} or {@code ResourceServer} bean replaces
 * them.
 */
@ConfigurationProperties(prefix = "udibo.oauth2.resource-server")
public class UdiboResourceServerProperties {
  private @Nullable String issuer;
  private @Nullable String audience;
  private @Nullable String jwksUri;
  private @Nullable String requiredScope;
  private @Nullable String realm;
  private Duration clockSkew = Duration.ZERO;
  private boolean formBodyTokens;
  private final Dpop dpop = new Dpop();

  /** Creates the defaults. */
  public UdiboResourceServerProperties() {}

  /**
   * The issuer whose access tokens are accepted.
   *
   * @return the issuer, or {@code null}
   */
  public @Nullable String getIssuer() {
    return issuer;
  }

  /**
   * Sets the issuer.
   *
   * @param issuer the issuer
   */
  public void setIssuer(@Nullable String issuer) {
    this.issuer = issuer;
  }

  /**
   * This resource's identifier, which tokens must name in {@code aud}.
   *
   * @return the audience, or {@code null}
   */
  public @Nullable String getAudience() {
    return audience;
  }

  /**
   * Sets the audience.
   *
   * @param audience the audience
   */
  public void setAudience(@Nullable String audience) {
    this.audience = audience;
  }

  /**
   * The issuer's key set URL; discovered from the issuer when unset.
   *
   * @return the URL, or {@code null}
   */
  public @Nullable String getJwksUri() {
    return jwksUri;
  }

  /**
   * Sets the key set URL.
   *
   * @param jwksUri the URL
   */
  public void setJwksUri(@Nullable String jwksUri) {
    this.jwksUri = jwksUri;
  }

  /**
   * The scope every request needs, space-delimited.
   *
   * @return the scope, or {@code null} for none
   */
  public @Nullable String getRequiredScope() {
    return requiredScope;
  }

  /**
   * Sets the required scope.
   *
   * @param requiredScope the scope
   */
  public void setRequiredScope(@Nullable String requiredScope) {
    this.requiredScope = requiredScope;
  }

  /**
   * The challenge realm; {@code Service} when unset.
   *
   * @return the realm, or {@code null}
   */
  public @Nullable String getRealm() {
    return realm;
  }

  /**
   * Sets the realm.
   *
   * @param realm the realm
   */
  public void setRealm(@Nullable String realm) {
    this.realm = realm;
  }

  /**
   * The leeway for the token's expiry; none by default.
   *
   * @return the skew
   */
  public Duration getClockSkew() {
    return clockSkew;
  }

  /**
   * Sets the clock skew.
   *
   * @param clockSkew the skew
   */
  public void setClockSkew(Duration clockSkew) {
    this.clockSkew = clockSkew;
  }

  /**
   * Whether an {@code access_token} in a form POST body is accepted; off by default.
   *
   * @return whether form body tokens are read
   */
  public boolean isFormBodyTokens() {
    return formBodyTokens;
  }

  /**
   * Sets whether form body tokens are read.
   *
   * @param formBodyTokens whether to read them
   */
  public void setFormBodyTokens(boolean formBodyTokens) {
    this.formBodyTokens = formBodyTokens;
  }

  /**
   * The DPoP settings.
   *
   * @return the settings
   */
  public Dpop getDpop() {
    return dpop;
  }

  /** Settings under {@code udibo.oauth2.resource-server.dpop}. */
  public static class Dpop {
    private boolean enabled;
    private @Nullable String origin;

    /** Creates the defaults: off. */
    public Dpop() {}

    /**
     * Whether DPoP-bound tokens are accepted with their proofs.
     *
     * @return whether DPoP is on
     */
    public boolean isEnabled() {
      return enabled;
    }

    /**
     * Turns DPoP on or off.
     *
     * @param enabled whether DPoP is on
     */
    public void setEnabled(boolean enabled) {
      this.enabled = enabled;
    }

    /**
     * This resource's public origin, which proofs must name; required with DPoP.
     *
     * @return the origin, or {@code null}
     */
    public @Nullable String getOrigin() {
      return origin;
    }

    /**
     * Sets the public origin.
     *
     * @param origin the origin, {@code scheme://host[:port]}
     */
    public void setOrigin(@Nullable String origin) {
      this.origin = origin;
    }
  }
}

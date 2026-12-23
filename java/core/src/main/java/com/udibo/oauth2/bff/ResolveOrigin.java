package com.udibo.oauth2.bff;

import com.udibo.oauth2.http.HttpRequest;
import org.jspecify.annotations.Nullable;

/**
 * Names the origin a request reached, for a {@link Bff} that serves several origins (preview
 * deployments, per-tenant hosts). The BFF moves the authorization endpoint and the redirect URI to
 * that origin, accepts the issuer at it, and builds its post-logout redirect there.
 *
 * <p>Answer only an origin you trust, from an allowlist or the deployment's configuration, never
 * the request's {@code Host} as it came, which the browser's sender controls.
 */
@FunctionalInterface
public interface ResolveOrigin {
  /**
   * The origin the request reached.
   *
   * @param request the browser's request
   * @return the origin, as {@code scheme://host[:port]}, or {@code null} for the BFF's own
   */
  @Nullable String resolve(HttpRequest request);
}

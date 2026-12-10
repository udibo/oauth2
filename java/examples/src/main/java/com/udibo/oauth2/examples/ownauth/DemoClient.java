package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.GrantType;
import java.util.List;
import java.util.Set;

/**
 * A registered client.
 *
 * @param id the client id
 * @param grants the grant types it may use
 * @param redirectUris its registered redirect URIs
 * @param name the name the consent page shows
 */
public record DemoClient(String id, Set<GrantType> grants, List<String> redirectUris, String name)
    implements Client {
  /** The page's client id. */
  public static final String ID = "spa";

  /** Copies the collections. */
  public DemoClient {
    grants = Set.copyOf(grants);
    redirectUris = List.copyOf(redirectUris);
  }

  /**
   * The client the BFF signs in as, with the redirect URIs of this app and its two companion
   * examples.
   *
   * @param config the settings
   * @return the client
   */
  public static DemoClient spa(OwnAuthConfig config) {
    return new DemoClient(
        ID,
        Set.of(
            GrantType.Standard.AUTHORIZATION_CODE,
            GrantType.Standard.REFRESH_TOKEN,
            GrantType.Standard.CLIENT_CREDENTIALS,
            GrantType.Standard.DEVICE_CODE),
        List.of(
            config.publicUrl() + "/auth/callback",
            config.apiServiceOrigin() + "/dev/callback",
            config.externalAppOrigin() + "/auth/callback"),
        "Example SPA");
  }
}

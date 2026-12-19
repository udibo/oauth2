package com.udibo.oauth2.identity;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Who a passkey ceremony is for. A passkey is bound to {@link #id()} (the RP ID) forever, so pass
 * it as explicit configuration (the registrable host your sign-in page is served on) and never
 * derive it from a request's {@code Host} header.
 *
 * @param id the RP ID: a host such as {@code login.example.com}, with no scheme or port
 * @param name the name a browser may show in its passkey prompt
 * @param origins every origin a response may come from, such as {@code https://login.example.com};
 *     a response from any other origin is refused, which is what makes a passkey phishing-resistant
 * @param topOrigins the top-level origins a cross-origin ceremony may run under: a response from an
 *     iframe ({@code crossOrigin} true) is accepted only when its client-data top origin is one of
 *     these. Empty by default, so a ceremony embedded in another site's page is refused. Each must
 *     be a serialised http or https origin such as {@code https://app.example.net}, with no path or
 *     trailing slash
 * @param relatedOrigins origins on other domains that use this RP ID through WebAuthn related
 *     origin requests, such as {@code https://login.shop.example} for the RP ID {@code
 *     login.example.com}; a response from one is accepted like one from {@code origins}. Browsers
 *     allow it only when {@code https://{id}/.well-known/webauthn} lists the origin, so publish
 *     that document with the same list. Empty by default. Each must be a serialised https origin
 *     (or http on {@code localhost} or a {@code *.localhost} host)
 */
public record PasskeyRelyingParty(
    String id,
    String name,
    List<String> origins,
    List<String> topOrigins,
    List<String> relatedOrigins) {
  /**
   * Checks the relying party.
   *
   * @param id the RP ID
   * @param name the display name
   * @param origins the allowed origins
   * @param topOrigins the allowed top origins
   * @param relatedOrigins the allowed related origins on other domains
   * @throws IllegalArgumentException when the id is empty, there are no origins, an origin is not a
   *     serialised {@code https} origin (or http on {@code localhost} or a {@code *.localhost}
   *     host) whose host is the RP ID or a subdomain of it, a related origin is not a serialised
   *     {@code https} origin (or http on {@code localhost} or a {@code *.localhost} host), or a top
   *     origin is not a serialised http or https origin
   */
  public PasskeyRelyingParty {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(name, "name");
    origins = List.copyOf(origins);
    topOrigins = List.copyOf(topOrigins);
    relatedOrigins = List.copyOf(relatedOrigins);
    if (id.isEmpty() || origins.isEmpty()) {
      throw new IllegalArgumentException("relyingParty needs an id and at least one origin");
    }
    for (String origin : origins) {
      if (!isRelyingPartyOrigin(origin, id)) {
        throw new IllegalArgumentException(
            "relyingParty.origins must hold serialised https origins (or http on localhost or"
                + " *.localhost) on the RP ID or a subdomain of it: "
                + origin);
      }
    }
    for (String origin : relatedOrigins) {
      if (!isSecureOrigin(origin)) {
        throw new IllegalArgumentException(
            "relyingParty.relatedOrigins must hold serialised https origins (or http on localhost"
                + " or *.localhost): "
                + origin);
      }
    }
    for (String origin : topOrigins) {
      if (!isSerialisedOrigin(origin)) {
        throw new IllegalArgumentException(
            "relyingParty.topOrigins must hold serialised origins such as"
                + " https://app.example.net: "
                + origin);
      }
    }
  }

  /**
   * A relying party with no related origins.
   *
   * @param id the RP ID
   * @param name the display name
   * @param origins the allowed origins
   * @param topOrigins the allowed top origins
   * @throws IllegalArgumentException as the canonical constructor does
   */
  public PasskeyRelyingParty(
      String id, String name, List<String> origins, List<String> topOrigins) {
    this(id, name, origins, topOrigins, List.of());
  }

  /**
   * A relying party with no top origins, so cross-origin ceremonies are refused.
   *
   * @param id the RP ID
   * @param name the display name
   * @param origins the allowed origins
   * @return the relying party
   * @throws IllegalArgumentException when the id is empty, there are no origins, or an origin is
   *     not a serialised {@code https} origin (or {@code http://localhost}) on the RP ID or a
   *     subdomain of it
   */
  public static PasskeyRelyingParty of(String id, String name, List<String> origins) {
    return new PasskeyRelyingParty(id, name, origins, List.of());
  }

  /**
   * This relying party with these top origins.
   *
   * @param topOrigins the allowed top origins
   * @return the new relying party
   * @throws IllegalArgumentException when a top origin is not a serialised http or https origin
   */
  public PasskeyRelyingParty withTopOrigins(List<String> topOrigins) {
    return new PasskeyRelyingParty(id, name, origins, topOrigins, relatedOrigins);
  }

  /**
   * This relying party with these related origins.
   *
   * @param relatedOrigins the allowed related origins on other domains
   * @return the new relying party
   * @throws IllegalArgumentException when a related origin is not a serialised https origin (or
   *     http on {@code localhost} or a {@code *.localhost} host)
   */
  public PasskeyRelyingParty withRelatedOrigins(List<String> relatedOrigins) {
    return new PasskeyRelyingParty(id, name, origins, topOrigins, relatedOrigins);
  }

  /** Every origin a response may come from: the origins, then the related origins. */
  List<String> allowedOrigins() {
    return java.util.stream.Stream.concat(origins.stream(), relatedOrigins.stream()).toList();
  }

  /** An allowed origin: a secure origin on the RP ID or a subdomain of it. */
  private static boolean isRelyingPartyOrigin(String origin, String rpId) {
    if (!isSecureOrigin(origin)) {
      return false;
    }
    String host = String.valueOf(URI.create(origin).getHost()).toLowerCase(Locale.ROOT);
    String id = rpId.toLowerCase(Locale.ROOT);
    return host.equals(id) || host.endsWith("." + id);
  }

  /** A serialised https origin, or http on localhost or a subdomain of it. */
  private static boolean isSecureOrigin(String origin) {
    if (!isSerialisedOrigin(origin)) {
      return false;
    }
    URI uri = URI.create(origin);
    String host = String.valueOf(uri.getHost()).toLowerCase(Locale.ROOT);
    return "https".equals(uri.getScheme())
        || host.equals("localhost")
        || host.endsWith(".localhost");
  }

  static boolean isSerialisedOrigin(String origin) {
    URI uri;
    try {
      uri = new URI(origin);
    } catch (URISyntaxException e) {
      return false;
    }
    String scheme = uri.getScheme();
    String host = uri.getHost();
    if (scheme == null
        || !(scheme.equals("http") || scheme.equals("https"))
        || host == null
        || host.isEmpty()
        || uri.getRawUserInfo() != null
        || !uri.getRawPath().isEmpty()
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || !host.equals(host.toLowerCase(Locale.ROOT))
        || !host.chars().allMatch(c -> c < 0x80)) {
      return false;
    }
    int port = uri.getPort();
    int defaultPort = scheme.equals("https") ? 443 : 80;
    String serialised =
        scheme + "://" + host + (port == -1 || port == defaultPort ? "" : ":" + port);
    return serialised.equals(origin);
  }
}

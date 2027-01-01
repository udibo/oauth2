package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Secret;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The credentials one request carried, to keep out of the error messages that quote the provider's
 * answer.
 */
final class SentCredentials {
  /** None, for an answer to a request without credentials. */
  static final SentCredentials NONE = new SentCredentials();

  /** Shorter values are left alone: replacing them would garble the message. */
  private static final int MIN_REDACTED_LENGTH = 8;

  private final List<String> values = new ArrayList<>();

  SentCredentials with(@Nullable String credential) {
    if (credential != null && credential.length() >= MIN_REDACTED_LENGTH) {
      String form = URLEncoder.encode(credential, StandardCharsets.UTF_8);
      values.add(credential);
      values.add(form);
      values.add(form.replace("+", "%20"));
    }
    return this;
  }

  SentCredentials with(@Nullable Secret credential) {
    return with(credential == null ? null : credential.expose());
  }

  /** Adds the payload of a {@code Basic} header and the secret inside it. */
  SentCredentials withBasic(@Nullable String authorization) {
    if (authorization == null) {
      return this;
    }
    with(authorization.replaceFirst("^Basic ", ""));
    return with(BasicAuth.tryParse(authorization).map(BasicAuth::pass).orElse(null));
  }

  /**
   * {@code text} with each credential replaced, plain or percent-encoded. Call it before {@link
   * ExternalShared#sanitizeProviderText}, whose cut could split one.
   */
  String redact(String text) {
    String redacted = text;
    for (String value : values) {
      redacted = redacted.replace(value, "[REDACTED]");
    }
    return redacted;
  }
}

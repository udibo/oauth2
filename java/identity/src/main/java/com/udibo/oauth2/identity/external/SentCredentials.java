package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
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

  private static final String REDACTED = "[REDACTED]";
  private static final Pattern ESCAPE = Pattern.compile("%[0-9A-F]{2}");

  private final List<String> values = new ArrayList<>();

  SentCredentials with(@Nullable String credential) {
    if (credential != null && credential.length() >= MIN_REDACTED_LENGTH) {
      String form = URLEncoder.encode(credential, StandardCharsets.UTF_8);
      String percent =
          form.replace("+", "%20")
              .replace("%7E", "~")
              .replace("%21", "!")
              .replace("%27", "'")
              .replace("%28", "(")
              .replace("%29", ")");
      values.add(credential);
      values.add(form);
      values.add(percent);
      values.add(lowerCaseEscapes(form));
      values.add(lowerCaseEscapes(percent));
      values.add(credential.replace("/", "\\/"));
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
   * {@code text} with each credential replaced, plain or encoded, and one a length cap cut short at
   * the end of it.
   */
  String redact(String text) {
    String redacted = text;
    for (String value : values) {
      redacted = redacted.replace(value, REDACTED);
    }
    int cut = 0;
    for (String value : values) {
      for (int length = Math.min(value.length() - 1, redacted.length());
          length >= MIN_REDACTED_LENGTH;
          length--) {
        if (redacted.endsWith(value.substring(0, length))) {
          cut = Math.max(cut, length);
          break;
        }
      }
    }
    return cut == 0 ? redacted : redacted.substring(0, redacted.length() - cut) + REDACTED;
  }

  /**
   * Whether {@code error}, or one that caused it, quotes a credential, which makes it unfit to
   * attach as a cause.
   */
  boolean quotedIn(Throwable error) {
    for (Throwable current = error; current != null; current = current.getCause()) {
      if (quotes(current.getMessage())
          || (current instanceof UpstreamOAuth2Exception upstream
              && (quotes(upstream.code().value())
                  || quotes(upstream.description().orElse(null))
                  || quotes(upstream.uri().orElse(null))))) {
        return true;
      }
    }
    return false;
  }

  private boolean quotes(@Nullable String text) {
    return text != null && !redact(text).equals(text);
  }

  private static String lowerCaseEscapes(String encoded) {
    return ESCAPE.matcher(encoded).replaceAll(escape -> escape.group().toLowerCase(Locale.ROOT));
  }
}

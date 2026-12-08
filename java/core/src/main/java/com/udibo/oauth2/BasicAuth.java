package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * HTTP Basic client credentials (RFC 6749 section 2.3.1), read and written as {@code
 * conformance/vectors/basic-auth.json} and the basic-credentials rule of {@code spec/text.yaml}
 * say.
 *
 * <p>The client id and secret are each form-url-encoded, joined by a colon and base64-encoded.
 * Parsing accepts {@code Basic} in any case, spaces around the scheme and token, and forgiving
 * base64; it splits at the first colon and form-url-decodes each part, keeping a part with an
 * invalid percent sequence exactly as received. The secret is a {@link Secret}, and a presented
 * secret of {@value Secret#PLACEHOLDER} is refused.
 *
 * {@snippet :
 * String header = BasicAuth.encode("my client", Secret.of("p+ss word"));
 * BasicAuth credentials = BasicAuth.parse(header);
 * String clientId = credentials.name(); // "my client"
 * }
 *
 * @param name the client id
 * @param pass the client secret
 */
public record BasicAuth(String name, Secret pass) {
  private static final String SCHEME = "basic";

  /**
   * Checks the parts.
   *
   * @throws IllegalArgumentException when the name is empty
   */
  public BasicAuth {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(pass, "pass");
    if (name.isEmpty()) {
      throw new IllegalArgumentException("a client id cannot be empty");
    }
  }

  /**
   * Reads credentials from an {@code Authorization} header.
   *
   * @param authorization the header value, or {@code null} when the request has none
   * @return the credentials
   * @throws OAuth2Exception {@code invalid_client} when the header is missing, is not Basic, or is
   *     malformed
   */
  public static BasicAuth parse(@Nullable String authorization) {
    if (authorization == null || authorization.isEmpty()) {
      throw invalid("authorization header required");
    }
    String token = token(authorization);
    if (token == null) {
      throw invalid("unsupported authorization header");
    }
    String decoded = forgivingBase64(token);
    if (decoded == null) {
      throw invalid("authorization header is not correctly encoded");
    }
    BasicAuth credentials = split(decoded);
    if (credentials == null) {
      throw invalid("authorization header is malformed");
    }
    return credentials;
  }

  /**
   * Like {@link #parse(String)}, but gives an empty result instead of throwing.
   *
   * @param authorization the header value, or {@code null}
   * @return the credentials, or empty
   */
  public static Optional<BasicAuth> tryParse(@Nullable String authorization) {
    if (authorization == null) {
      return Optional.empty();
    }
    String token = token(authorization);
    String decoded = token == null ? null : forgivingBase64(token);
    return Optional.ofNullable(decoded == null ? null : split(decoded));
  }

  /**
   * Builds an {@code Authorization} header value.
   *
   * @param clientId the client id
   * @param clientSecret the client secret
   * @return {@code Basic} and the encoded credentials
   * @throws IllegalArgumentException when either value holds a lone surrogate
   */
  public static String encode(String clientId, Secret clientSecret) {
    return encode(clientId, clientSecret.expose());
  }

  /**
   * Builds an {@code Authorization} header value from a plain secret.
   *
   * @param clientId the client id
   * @param clientSecret the client secret
   * @return {@code Basic} and the encoded credentials
   * @throws IllegalArgumentException when either value holds a lone surrogate
   */
  public static String encode(String clientId, String clientSecret) {
    String joined = FormUrl.encode(clientId) + ":" + FormUrl.encode(clientSecret);
    return "Basic "
        + Base64.getEncoder().encodeToString(joined.getBytes(StandardCharsets.US_ASCII));
  }

  /** The base64 token of {@code " *basic +token *"}, or null. */
  private static @Nullable String token(String header) {
    int start = 0;
    int end = header.length();
    while (start < end && header.charAt(start) == ' ') {
      start++;
    }
    while (end > start && header.charAt(end - 1) == ' ') {
      end--;
    }
    if (end - start < SCHEME.length() + 2
        || !header.regionMatches(true, start, SCHEME, 0, SCHEME.length())
        || header.charAt(start + SCHEME.length()) != ' ') {
      return null;
    }
    int at = start + SCHEME.length();
    while (header.charAt(at) == ' ') {
      at++;
    }
    String token = header.substring(at, end);
    int padding = token.length();
    while (padding > 0 && token.charAt(padding - 1) == '=') {
      padding--;
    }
    if (padding == 0) {
      return null;
    }
    for (int i = 0; i < padding; i++) {
      if (!isBase64(token.charAt(i))) {
        return null;
      }
    }
    return token;
  }

  private static boolean isBase64(char c) {
    return (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c == '+'
        || c == '/';
  }

  /**
   * Forgiving base64 as the web platform defines it: one or two padding characters only when the
   * length is a multiple of four, leftover bits ignored. Each byte becomes the character with that
   * code point.
   */
  private static @Nullable String forgivingBase64(String token) {
    String data = token;
    if (data.length() % 4 == 0) {
      if (data.endsWith("==")) {
        data = data.substring(0, data.length() - 2);
      } else if (data.endsWith("=")) {
        data = data.substring(0, data.length() - 1);
      }
    }
    if (data.length() % 4 == 1 || data.indexOf('=') >= 0) {
      return null;
    }
    StringBuilder out = new StringBuilder(data.length() * 3 / 4);
    int buffer = 0;
    int bits = 0;
    for (int i = 0; i < data.length(); i++) {
      buffer = (buffer << 6) | sextet(data.charAt(i));
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.append((char) ((buffer >> bits) & 0xFF));
      }
    }
    return out.toString();
  }

  private static int sextet(char c) {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    return c == '+' ? 62 : 63;
  }

  private static @Nullable BasicAuth split(String decoded) {
    int colon = decoded.indexOf(':');
    if (colon <= 0) {
      return null;
    }
    String name = decoded.substring(0, colon);
    String pass = decoded.substring(colon + 1);
    if (pass.indexOf('\n') >= 0 || pass.indexOf('\r') >= 0) {
      return null;
    }
    String decodedName = FormUrl.decodeStrict(name);
    String decodedPass = FormUrl.decodeStrict(pass);
    String secret = decodedPass == null ? pass : decodedPass;
    if (Secret.isPlaceholder(secret)) {
      return null;
    }
    return new BasicAuth(decodedName == null ? name : decodedName, Secret.of(secret));
  }

  private static OAuth2Exception invalid(String message) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, message);
  }
}

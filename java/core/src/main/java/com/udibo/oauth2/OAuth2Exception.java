package com.udibo.oauth2;

import com.udibo.httperror.HttpException;
import java.io.Serial;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth error: an {@link HttpException} that carries an OAuth error code from {@code
 * spec/errors.yaml}, and serializes as the RFC 6749 section 5.2 error response ({@link
 * #toOAuth2Json()}) or as RFC 9457 Problem Details ({@link #toJson()}).
 *
 * <p>The code fixes the status and title. The description is the error's message: it becomes the
 * public {@code error_description} only when the error is exposed, which by default it is below
 * 500, so a {@code server_error} never shows its message.
 *
 * {@snippet :
 * throw OAuth2Exception.builder(ErrorCode.Standard.INVALID_GRANT)
 *     .description("The authorization code has expired.")
 *     .build();
 * }
 *
 * <p>Code the application writes (stores, hooks, policies) throws any exception; the library
 * converts it at the endpoint boundary with {@link #from(Throwable)}, which looks only at the
 * thrown exception itself, never at its cause (rule 8 of the repository's {@code PORTING.md}).
 */
public class OAuth2Exception extends HttpException {
  @Serial private static final long serialVersionUID = 1L;

  /** The content type of an RFC 6749 error response. */
  public static final String OAUTH2_MEDIA_TYPE = "application/json;charset=UTF-8";

  private static final Set<String> RESERVED = Set.of("error", "error_description", "error_uri");

  /** The error code. */
  private final ErrorCode.Standard code;

  /** The {@code error_uri}, when one was given. */
  private final @Nullable String uri;

  /**
   * Creates an error from a builder. Subclasses call this; applications use {@link
   * Builder#build()}.
   *
   * @param builder the error's data
   */
  protected OAuth2Exception(Builder builder) {
    super(builder.http());
    this.code = builder.code;
    this.uri = builder.uri;
  }

  /**
   * Starts building an error of a code.
   *
   * @param code the error code
   * @return a new builder
   */
  public static Builder builder(ErrorCode.Standard code) {
    return new Builder(code);
  }

  /**
   * Creates an error of a code with a description.
   *
   * @param code the error code
   * @param description the description, public only when the error is exposed
   * @return the error
   */
  public static OAuth2Exception of(ErrorCode.Standard code, String description) {
    return builder(code).description(description).build();
  }

  /**
   * Converts anything an endpoint caught into the error it answers with. This is the boundary of
   * rule 8; it looks only at {@code throwable} itself, never at its cause.
   *
   * <ul>
   *   <li>An {@code OAuth2Exception} (a local error, which the application or the library built for
   *       this response) is answered as itself, keeping only the headers {@code spec/errors.yaml}
   *       allows on its code: {@code cache-control}, {@code pragma}, {@code www-authenticate} and
   *       the code's own headers. A {@code set-cookie} or {@code location} is dropped. The same
   *       instance is returned when nothing is dropped.
   *   <li>Anything else, including an {@link UpstreamOAuth2Exception} and a plain {@link
   *       HttpException}, becomes an unexposed {@code server_error} whose cause is {@code
   *       throwable}, kept for logs only.
   * </ul>
   *
   * <p>Callers handle cancellation first: an {@link InterruptedException} propagates and is never
   * converted into an error response.
   *
   * @param throwable what the endpoint caught
   * @return the error to answer with
   */
  public static OAuth2Exception from(@Nullable Throwable throwable) {
    if (throwable instanceof OAuth2Exception local) {
      return local.withAllowedHeaders();
    }
    String message =
        throwable instanceof UpstreamOAuth2Exception ? "upstream error" : "unexpected error";
    return builder(ErrorCode.Standard.SERVER_ERROR).description(message).cause(throwable).build();
  }

  private OAuth2Exception withAllowedHeaders() {
    Map<String, List<String>> fields = headers().map();
    if (fields.keySet().stream().allMatch(code::allowsHeader)) {
      return this;
    }
    Builder copy = builder(code).cause(getCause());
    copy.description = message();
    copy.uri = uri;
    copy.expose = exposed();
    copy.status = status();
    extensions()
        .forEach((name, value) -> {
          if (!RESERVED.contains(name)) {
            copy.extensions.put(name, value);
          }
        });
    fields.forEach((name, values) -> {
      if (code.allowsHeader(name) && !name.equals("content-type")) {
        values.forEach(value -> copy.header(name, value));
      }
    });
    copy.contentType = headers().firstValue("content-type").orElse(null);
    return copy.build();
  }

  /**
   * The error code.
   *
   * @return the code
   */
  public ErrorCode.Standard code() {
    return code;
  }

  /**
   * The {@code error_uri}: a URI identifying a page with information about the error. It is also
   * the Problem Details {@code type}.
   *
   * @return the URI, or empty
   */
  public Optional<String> uri() {
    return Optional.ofNullable(uri);
  }

  /**
   * The public {@code error_description}: the description when the error is exposed and has one,
   * otherwise the code's default description.
   *
   * @return the description sent to the client
   */
  public String description() {
    return detail();
  }

  /**
   * The RFC 6749 section 5.2 error response body: {@code error}, {@code error_description} and,
   * when set, {@code error_uri}. Send it with the {@value #OAUTH2_MEDIA_TYPE} content type.
   * Extension members appear only in the Problem Details form ({@link #toJson()}).
   *
   * @return the JSON text
   */
  public String toOAuth2Json() {
    StringBuilder out = new StringBuilder("{\"error\":");
    quote(out, code.value());
    out.append(",\"error_description\":");
    quote(out, detail());
    if (uri != null) {
      out.append(",\"error_uri\":");
      quote(out, uri);
    }
    return out.append('}').toString();
  }

  /**
   * The RFC 6749 error response body as UTF-8 bytes.
   *
   * @return the body
   */
  public byte[] toOAuth2JsonBytes() {
    return toOAuth2Json().getBytes(StandardCharsets.UTF_8);
  }

  private static void quote(StringBuilder out, String value) {
    out.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        default -> {
          if (c < 0x20 || (Character.isSurrogate(c) && !validSurrogate(value, i))) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }

  private static boolean validSurrogate(String value, int i) {
    char c = value.charAt(i);
    if (Character.isHighSurrogate(c)) {
      return i + 1 < value.length() && Character.isLowSurrogate(value.charAt(i + 1));
    }
    return i > 0 && Character.isHighSurrogate(value.charAt(i - 1));
  }

  /** The data an {@link OAuth2Exception} is built from. A builder is not thread-safe. */
  public static final class Builder {
    private final ErrorCode.Standard code;
    private @Nullable String description;
    private @Nullable String uri;
    private @Nullable Boolean expose;
    private @Nullable Throwable cause;
    private @Nullable String contentType;
    private int status;
    private final Map<String, @Nullable Object> extensions = new LinkedHashMap<>();
    private final HttpException.Builder headers = HttpException.builder();

    private Builder(ErrorCode.Standard code) {
      this.code = code;
      this.status = code.status();
    }

    /**
     * Overrides the status the code fixes, for the one answer an endpoint sends with another
     * status: a body past the size limit is a 413 {@code invalid_request}.
     */
    Builder status(int value) {
      this.status = value;
      return this;
    }

    /**
     * Sets the description. It is the error's message: public only when the error is exposed.
     *
     * @param description the description
     * @return this builder
     */
    public Builder description(String description) {
      this.description = description;
      return this;
    }

    /**
     * Sets the {@code error_uri}, also used as the Problem Details {@code type}. An empty URI
     * counts as none.
     *
     * @param uri the URI
     * @return this builder
     */
    public Builder uri(String uri) {
      this.uri = uri.isEmpty() ? null : uri;
      return this;
    }

    /**
     * Sets whether the description is safe to show the client. Defaults to true below status 500
     * and false from 500.
     *
     * @param expose whether the description is public
     * @return this builder
     */
    public Builder expose(boolean expose) {
      this.expose = expose;
      return this;
    }

    /**
     * Sets the exception that caused this one, kept for logs and never sent.
     *
     * @param cause the cause, or {@code null}
     * @return this builder
     */
    public Builder cause(@Nullable Throwable cause) {
      this.cause = cause;
      return this;
    }

    /**
     * Adds a Problem Details extension member, as {@link HttpException.Builder#extension(String,
     * Object)} does.
     *
     * @param name the member name
     * @param value a JSON value
     * @return this builder
     * @throws IllegalArgumentException if the name is {@code error}, {@code error_description} or
     *     {@code error_uri}, which the error sets itself, or the value is not a JSON value
     */
    public Builder extension(String name, @Nullable Object value) {
      if (RESERVED.contains(name)) {
        throw new IllegalArgumentException(name + " is set by the error itself");
      }
      HttpException.builder().extension(name, value);
      extensions.put(name, value);
      return this;
    }

    /**
     * Adds a response header value. An endpoint keeps only the headers {@code spec/errors.yaml}
     * allows on the code (see {@link #from(Throwable)}).
     *
     * @param name a header name
     * @param value a header value
     * @return this builder
     * @throws IllegalArgumentException if the name or value is invalid
     */
    public Builder header(String name, String value) {
      headers.header(name, value);
      return this;
    }

    /**
     * Builds the error.
     *
     * @return the error
     */
    public OAuth2Exception build() {
      return new OAuth2Exception(this);
    }

    private HttpException.Builder http() {
      HttpException.Builder http =
          headers.status(status).title(code.title()).extension("error", code.value());
      if (contentType != null) {
        http.header("content-type", contentType);
      }
      if (description != null) {
        http.message(description);
      }
      if (uri != null) {
        http.type(uri).extension("error_uri", uri);
      }
      if (expose != null) {
        http.expose(expose);
      }
      http.cause(cause);
      extensions.forEach(http::extension);
      return http;
    }
  }
}

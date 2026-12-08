package com.udibo.oauth2.http;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * An immutable HTTP request: the value the core takes from a framework adapter and gives to an
 * {@link HttpTransport} (root {@code PORTING.md} rule 17).
 *
 * <p>The URI is absolute, with an {@code http} or {@code https} scheme, a host and no user
 * information. The body is copied in and out, so no caller can change it after construction. {@link
 * #toString()} leaves out the query, the headers and the body, which may carry credentials.
 */
public final class HttpRequest {
  private final String method;
  private final URI uri;
  private final HttpHeaders headers;
  private final byte[] body;

  private HttpRequest(String method, URI uri, HttpHeaders headers, byte[] body) {
    this.method = method;
    this.uri = uri;
    this.headers = headers;
    this.body = body;
  }

  /**
   * A builder for a request.
   *
   * @param method the method, such as {@code GET}; an RFC 9110 token, kept as spelled
   * @param uri the absolute target
   * @return a builder with no headers and an empty body
   * @throws IllegalArgumentException when the method is not a token or the URI is not an absolute
   *     {@code http} or {@code https} URI with a host and no user information
   */
  public static Builder builder(String method, URI uri) {
    return new Builder(method, uri);
  }

  /**
   * A {@code GET} request with no headers.
   *
   * @param uri the absolute target
   * @return the request
   * @throws IllegalArgumentException as {@link #builder} does
   */
  public static HttpRequest get(URI uri) {
    return builder("GET", uri).build();
  }

  /**
   * The method.
   *
   * @return the method, as spelled
   */
  public String method() {
    return method;
  }

  /**
   * The target.
   *
   * @return the absolute URI
   */
  public URI uri() {
    return uri;
  }

  /**
   * The header fields.
   *
   * @return the headers
   */
  public HttpHeaders headers() {
    return headers;
  }

  /**
   * The body.
   *
   * @return a copy of the body bytes, empty when there is none
   */
  public byte[] body() {
    return body.clone();
  }

  /**
   * The body's length.
   *
   * @return the number of body bytes
   */
  public int bodyLength() {
    return body.length;
  }

  /**
   * A builder that starts from this request.
   *
   * @return a builder holding this request's values
   */
  public Builder toBuilder() {
    Builder builder = new Builder(method, uri);
    builder.headers = headers.toBuilder();
    builder.body = body;
    return builder;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof HttpRequest request
        && method.equals(request.method)
        && uri.equals(request.uri)
        && headers.equals(request.headers)
        && Arrays.equals(body, request.body);
  }

  @Override
  public int hashCode() {
    return Objects.hash(method, uri, headers, Arrays.hashCode(body));
  }

  /**
   * The method and the target without its query.
   *
   * @return text safe to log
   */
  @Override
  public String toString() {
    return method + " " + uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath();
  }

  /** Builds an {@link HttpRequest}. */
  public static final class Builder {
    private final String method;
    private final URI uri;
    private HttpHeaders.Builder headers = HttpHeaders.builder();
    private byte[] body = new byte[0];

    private Builder(String method, URI uri) {
      if (!HttpHeaders.isToken(method)) {
        throw new IllegalArgumentException("invalid method");
      }
      checkUri(uri);
      this.method = method;
      this.uri = uri;
    }

    /**
     * Appends a header field.
     *
     * @param name the field name
     * @param value the field value
     * @return this builder
     * @throws IllegalArgumentException for an invalid field
     */
    public Builder header(String name, String value) {
      headers.add(name, value);
      return this;
    }

    /**
     * Replaces the header fields.
     *
     * @param headers the new fields
     * @return this builder
     */
    public Builder headers(HttpHeaders headers) {
      this.headers = headers.toBuilder();
      return this;
    }

    /**
     * Sets the body.
     *
     * @param body the bytes, copied
     * @return this builder
     */
    public Builder body(byte[] body) {
      this.body = body.clone();
      return this;
    }

    /**
     * Sets the body to text in UTF-8.
     *
     * @param body the text
     * @return this builder
     */
    public Builder body(String body) {
      this.body = body.getBytes(StandardCharsets.UTF_8);
      return this;
    }

    /**
     * The request.
     *
     * @return an immutable request
     */
    public HttpRequest build() {
      return new HttpRequest(method, uri, headers.build(), body);
    }
  }

  private static void checkUri(URI uri) {
    String scheme = uri.getScheme();
    if (scheme == null
        || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
        || uri.isOpaque()
        || uri.getHost() == null
        || uri.getRawUserInfo() != null) {
      throw new IllegalArgumentException(
          "a request URI is absolute http or https with a host and no user information");
    }
  }
}
